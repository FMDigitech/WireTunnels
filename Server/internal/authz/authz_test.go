// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

package authz

import (
	"context"
	"testing"
)

func TestCanMatrix(t *testing.T) {
	g := func(r Role) Identity { return Identity{Grants: map[string]Role{"A": r}} }
	cases := []struct {
		id   Identity
		net  string
		a    Action
		want Decision
	}{
		{Identity{Owner: true}, "A", ManageTokens, Allow},
		{Identity{Owner: true}, "Z", WritePeers, Allow},
		{g(RoleAdmin), "A", ReadNetwork, Allow},
		{g(RoleAdmin), "A", WritePeers, Allow},
		{g(RoleAdmin), "A", ReadAudit, Allow},
		{g(RoleAdmin), "A", ManageTokens, Allow},
		{g(RoleOperator), "A", ReadNetwork, Allow},
		{g(RoleOperator), "A", WritePeers, Allow},
		{g(RoleOperator), "A", ReadAudit, Allow},
		{g(RoleOperator), "A", ManageTokens, Forbidden},
		{g(RoleViewer), "A", ReadNetwork, Allow},
		{g(RoleViewer), "A", ReadAudit, Allow},
		{g(RoleViewer), "A", WritePeers, Forbidden},
		{g(RoleViewer), "A", ManageTokens, Forbidden},
		{g(RoleAdmin), "A", ManageNetwork, Allow},
		{g(RoleOperator), "A", ManageNetwork, Forbidden},
		{g(RoleViewer), "A", ManageNetwork, Forbidden},
		{g(RoleAdmin), "B", ManageNetwork, Hidden},
		{g(RoleAdmin), "A", RemovePeers, Forbidden},
		{g(RoleAdmin), "A", GrantAccess, Forbidden},
		{g(RoleAdmin), "A", ConfigureNetwork, Forbidden},
		{g(RoleAdmin), "B", RemovePeers, Hidden},
		{Identity{Owner: true}, "A", RemovePeers, Allow},
		{Identity{Owner: true}, "A", GrantAccess, Allow},
		{Identity{Owner: true}, "A", ConfigureNetwork, Allow},
		// Another network is hidden whatever the role.
		{g(RoleAdmin), "B", ReadNetwork, Hidden},
		{g(RoleAdmin), "B", WritePeers, Hidden},
		{g(RoleAdmin), "B", ManageTokens, Hidden},
		{g(RoleAdmin), "", ReadNetwork, Hidden},
		{Identity{}, "A", ReadNetwork, Hidden},
		// Unknown roles and actions are refused.
		{g(Role("root")), "A", ReadNetwork, Forbidden},
		{g(RoleAdmin), "A", Action(99), Forbidden},
		{Identity{Owner: true}, "A", Action(0), Forbidden},
	}
	for _, c := range cases {
		if got := Can(c.id, c.net, c.a); got != c.want {
			t.Errorf("Can(%+v, %q, %d) = %d, want %d", c.id, c.net, c.a, got, c.want)
		}
	}
}

func TestVisible(t *testing.T) {
	id := Identity{Grants: map[string]Role{"A": RoleViewer, "B": RoleAdmin}}
	all, nets := Visible(id, ManageTokens)
	if all || len(nets) != 1 || nets[0] != "B" {
		t.Fatalf("ManageTokens: %v %v", all, nets)
	}
	if _, nets := Visible(id, ReadAudit); len(nets) != 2 {
		t.Fatalf("ReadAudit: %v", nets)
	}
	if all, _ := Visible(Identity{Owner: true}, ReadAudit); !all {
		t.Fatal("owner not all")
	}
	if all, nets := Visible(Identity{}, ReadAudit); all || len(nets) != 0 {
		t.Fatal("empty identity sees something")
	}
}

func TestTokensAreTheOwners(t *testing.T) {
	admin := Identity{TokenID: "t1", Grants: map[string]Role{"A": RoleAdmin, "C": RoleViewer}}
	if !CanSeeToken(admin, "t2", false, map[string]Role{"A": RoleOperator}) {
		t.Fatal("admin cannot see a token of its network")
	}
	if CanSeeToken(admin, "t2", true, nil) || CanSeeToken(admin, "t2", false, map[string]Role{"C": RoleViewer}) {
		t.Fatal("admin sees a token outside its networks")
	}
	if !CanRevokeToken(admin, "t1") || CanRevokeToken(admin, "t2") {
		t.Fatal("a token revokes itself and nothing else")
	}
	if !CanRevokeToken(Identity{Owner: true}, "t2") {
		t.Fatal("an owner cannot revoke")
	}
	owner := Identity{Owner: true}
	if CanTouch(admin, "A", true, "") == Allow || CanTouch(admin, "A", false, "") != Allow || CanTouch(owner, "A", true, "x") != Allow {
		t.Fatal("owner-only things")
	}
	bound := Identity{TokenID: "t1", PeerID: "p1", Grants: map[string]Role{"A": RoleAdmin}}
	if CanTouch(admin, "A", false, "t1") != Allow || CanTouch(bound, "A", false, "p1") != Allow {
		t.Fatal("an administrator touches its own devices")
	}
	operator := Identity{TokenID: "t3", Grants: map[string]Role{"A": RoleOperator}}
	if CanTouch(bound, "A", false, "t1") == Allow || CanTouch(operator, "A", false, "p1") == Allow || Manager(operator, "A") != "" {
		t.Fatal("another administrator's device")
	}
}

func TestContext(t *testing.T) {
	if _, ok := FromContext(context.Background()); ok {
		t.Fatal("identity from an empty context")
	}
	ctx := WithIdentity(context.Background(), Identity{Actor: "x", Owner: true})
	if id, ok := FromContext(ctx); !ok || id.Actor != "x" || !id.Owner {
		t.Fatal("round trip")
	}
	for _, s := range []string{"admin", "operator", "viewer"} {
		if _, err := ParseRole(s); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ParseRole("owner"); err == nil {
		t.Fatal("owner is not a network role")
	}
}
