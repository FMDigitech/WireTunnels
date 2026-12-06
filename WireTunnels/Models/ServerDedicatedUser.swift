import Foundation

// The dedicated "wiretunnels" user (ROADMAP-PIATTAFORMA.md 1.2): instead of root or a personal
// account, WireTunnels logs in as a user that may run only wtctl as root, through sudo without a
// password. The user creates it once from the app with an administrator's login and password;
// after that only this Mac's key is used. Nothing here runs anything: it builds the fixed
// commands that ServerSetupModel sends.

nonisolated enum DedicatedUser {
    static let name = "wiretunnels"
    static let libDirectory = "/usr/local/libexec/wiretunnels"

    /// How the administrator who creates the user becomes root.
    enum Elevation: String, Equatable {
        /// Already root.
        case root
        /// sudo, with the administrator's own password.
        case sudo
        /// No sudo on the system: su with root's password (needs a terminal on the server).
        case su
    }

    /// Run as the administrator, without privileges: prints root, sudo or su.
    static let elevationCheck =
        "if [ \"$(id -u)\" = 0 ]; then echo root; elif command -v sudo >/dev/null 2>&1; then echo sudo; else echo su; fi"

    /// What su prints before reading root's password (with LC_ALL=C).
    static let suPrompt = "Password:"

    static func elevation(from output: String) -> Elevation? {
        Elevation(rawValue: output.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    /// The root script that creates the user, its key, wtctl and the one sudo rule. Idempotent:
    /// running it again refreshes wtctl and the files and adds the key once. Nil for a key line
    /// the server would not accept.
    static func setupScript(publicKey: String) -> String? {
        guard MacSSHKey.isPublicKeyLine(publicKey) else { return nil }
        let lib = libDirectory
        return """
        set -eu
        # su keeps the administrator's PATH, which often lacks the sbin directories (useradd, visudo).
        PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
        export PATH
        U=\(name)
        LIB=\(lib)
        KEY=\(ServerSetup.quote(publicKey))
        say() { echo "wiretunnels-setup: $*"; }
        # sudo is how the dedicated user runs wtctl: install it when the system has none.
        if ! command -v sudo >/dev/null 2>&1; then
          say "installing sudo"
          if command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq sudo
          elif command -v dnf >/dev/null 2>&1; then dnf install -y -q sudo
          elif command -v yum >/dev/null 2>&1; then yum install -y -q sudo
          elif command -v apk >/dev/null 2>&1; then apk add -q sudo
          elif command -v zypper >/dev/null 2>&1; then zypper -n -q install sudo
          else say "sudo is missing and no package manager was found to install it"; exit 3; fi
        fi
        if ! id "$U" >/dev/null 2>&1; then
          if command -v useradd >/dev/null 2>&1; then useradd --system --create-home --shell /bin/sh "$U"
          else adduser -S -D -h "/home/$U" -s /bin/sh "$U"; fi
        fi
        # No password, but not locked: without PAM, sshd refuses keys for a locked account.
        echo "$U:*" | chpasswd -e
        H=$(awk -F: -v u="$U" '$1 == u { print $6 }' /etc/passwd)
        [ -n "$H" ] && [ -d "$H" ] || { say "the home directory of $U is missing"; exit 5; }
        install -d -m 0755 -o root -g root "$LIB"
        cat > "$LIB/wtctl.new" <<'__WIRETUNNELS_WTCTL__'
        \(ServerSetup.wtctlScript)__WIRETUNNELS_WTCTL__
        cat > "$LIB/compose.yaml.new" <<'__WIRETUNNELS_COMPOSE__'
        \(ServerSetup.composeYAML)__WIRETUNNELS_COMPOSE__
        cat > "$LIB/wtd-update.sh.new" <<'__WIRETUNNELS_UPDATE__'
        \(ServerSetup.updateScript)__WIRETUNNELS_UPDATE__
        cat > "$LIB/wtd-verify.sh.new" <<'__WIRETUNNELS_VERIFY__'
        \(ServerSetup.verifyScript)__WIRETUNNELS_VERIFY__
        cat > "$LIB/install-docker.sh.new" <<'__WIRETUNNELS_DOCKER__'
        \(ServerSetup.installDockerScript)__WIRETUNNELS_DOCKER__
        chown root:root "$LIB/wtctl.new" "$LIB/compose.yaml.new" "$LIB/wtd-update.sh.new" "$LIB/wtd-verify.sh.new" "$LIB/install-docker.sh.new"
        chmod 0755 "$LIB/wtctl.new" "$LIB/wtd-update.sh.new" "$LIB/wtd-verify.sh.new" "$LIB/install-docker.sh.new"
        mv -f "$LIB/wtd-verify.sh.new" "$LIB/wtd-verify.sh"
        mv -f "$LIB/install-docker.sh.new" "$LIB/install-docker.sh"
        chmod 0644 "$LIB/compose.yaml.new"
        mv -f "$LIB/wtctl.new" "$LIB/wtctl"
        mv -f "$LIB/compose.yaml.new" "$LIB/compose.yaml"
        mv -f "$LIB/wtd-update.sh.new" "$LIB/wtd-update.sh"
        # One rule: this user may run wtctl as root, nothing else. Checked by visudo before use.
        install -d -m 0750 /etc/sudoers.d
        printf '%s ALL=(root) NOPASSWD: %s\\n' "$U" "$LIB/wtctl" > /etc/sudoers.d/wiretunnels.tmp
        chmod 0440 /etc/sudoers.d/wiretunnels.tmp
        visudo -cf /etc/sudoers.d/wiretunnels.tmp >/dev/null || { rm -f /etc/sudoers.d/wiretunnels.tmp; say "the sudo rule is not valid"; exit 4; }
        mv -f /etc/sudoers.d/wiretunnels.tmp /etc/sudoers.d/wiretunnels
        if ! grep -Eq '^[#@]includedir[[:space:]]+/etc/sudoers.d' /etc/sudoers; then
          cp /etc/sudoers /etc/sudoers.wiretunnels-backup
          printf '\\n@includedir /etc/sudoers.d\\n' >> /etc/sudoers
          visudo -c >/dev/null || { cp /etc/sudoers.wiretunnels-backup /etc/sudoers; say "could not enable /etc/sudoers.d"; exit 4; }
        fi
        sudo -l -U "$U" "$LIB/wtctl" version >/dev/null || { say "sudo does not allow $U to run wtctl"; exit 4; }
        # The home belongs to $U: everything under it is done with that user's rights, never
        # root's, so a link planted there reaches only what the user could already change. Last,
        # so a home the user broke cannot stop the files above from being updated.
        printf '%s\\n' "$KEY" | su -s /bin/sh "$U" -c 'set -eu; umask 077; IFS= read -r k; d="$HOME/.ssh"; mkdir -p "$d"; chmod 700 "$d"; f="$d/authorized_keys"; touch "$f"; grep -qxF "$k" "$f" || printf "%s\\n" "$k" >> "$f"; chmod 600 "$f"' ||
          { say "the key could not be added to $H/.ssh/authorized_keys"; exit 5; }
        echo "setup=ok"
        """
    }

    /// The command line for the administrator's login and the bytes for its standard input.
    /// sudo and su read the password first; with su the server needs a terminal (`tty`).
    static func command(_ elevation: Elevation, script: String, password: String) -> (command: String, stdin: String?, tty: Bool) {
        let inner = "sh -c " + ServerSetup.quote(script)
        switch elevation {
        case .root: return (inner, nil, false)
        case .sudo: return ("sudo -k -S -p '' " + inner, password + "\n", false)
        // LC_ALL=C: su asks "Password:" in English, the text the app waits for before answering.
        case .su: return ("LC_ALL=C LANG=C su root -c " + ServerSetup.quote(inner), password + "\n", true)
        }
    }

    /// The administrator's and root's passwords never reach the log or the screen, even when a
    /// terminal echoes them back.
    static func redact(_ text: String, _ secrets: [String]) -> String {
        secrets.filter { $0.count >= 3 }.reduce(text) { $0.replacingOccurrences(of: $1, with: "•••") }
    }

    /// Plain reasons for the failures of the setup script and of su.
    static func explain(status: Int32, output: String) -> String {
        let text = output.lowercased()
        if text.contains("authentication failure") || text.contains("incorrect password") || text.contains("sorry, try again") {
            return "The password for administrator rights was not accepted"
        }
        if text.contains("is not in the sudoers file") || text.contains("not allowed to run sudo") {
            return "This account may not use sudo. Use root's password instead, or an account that may use sudo"
        }
        switch status {
        case 3: return "sudo is missing on the server and could not be installed. Install it, then try again"
        case 4: return "The sudo rule for the wiretunnels user could not be set up: " + lastLine(output)
        case 5: return "The wiretunnels user could not be created: " + lastLine(output)
        default: return "Creating the wiretunnels user failed: " + lastLine(output)
        }
    }

    private static func lastLine(_ text: String) -> String {
        text.split(whereSeparator: \.isNewline).last.map { String($0).trimmingCharacters(in: .whitespaces) } ?? "no details"
    }
}
