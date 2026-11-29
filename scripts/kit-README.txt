ircollect field kit
===================

Start
  Windows   Right-click ircollect.exe > Run as administrator. Your browser opens
            the collector. (Double-clicking works too; it offers to restart
            as administrator.)
  macOS     Open Terminal in this folder:  sudo ./ircollect gui
            (or ./ircollect and use "Restart as administrator")
  Linux     sudo ./ircollect gui     (desktop)    or
            sudo ./ircollect         (server: text menu)
  ESXi /    Copy the Linux build to a datastore and run ./ircollect, or use
  network   "ircollect remote" from a jump host.

Full instructions: USER-GUIDE.md in this folder.

In the browser you go through seven steps:
  1 Case details     case ID, your name, case server address, token and pin
  2 This machine     how it was identified; restart as administrator
  3 What to collect  tick categories and items; estimate sizes first
  4 User files       Downloads, Desktop, attachments: pick which files to copy
  5 Threat scan      YARA + IOC sweep; pick which matches to include
  6 Disk, memory,    full disk image, memory dump, packet capture
    network          (saved in their own folder; carry them on a drive)
  7 Collect and send build the package, then send it or keep it here

Nothing leaves the machine until you press "Send to case server".
Possibly malicious files are stored neutralised (.ircq) so antivirus does not
delete the package; restore them in the lab with: ircollect decode <file> <out>

Settings
  Copy ircollect.json.example to ircollect.json and fill in the case, server,
  token and pin so the field team does not have to type them.
  Add "encrypt_to": ["age1..."] (the lab's public key from 'ircollect keygen')
  to seal packages so only the lab can open them.

Before you go
  Send EDR-ALLOWLIST.md to the client's security team so they can allow this
  kit by hash (or signer) before you arrive.
  Check the machine's clock on the "This machine" step (or --ntp /
  --trusted-time); a warning appears if it is 2 minutes or more out.

Many machines
  Start the case server with --plan and --expect, then run on every host:
    ircollect collect --fleet --config <shared>\ircollect.json
  Watch https://<case server>:8443/dashboard (password: the case token).

Old Windows (7, 8.1, 2008 R2, 2012 R2)
  Use the windows-legacy kit; it opens the text menu by default.

Folders
  rules/yara   YARA rules (add your own .yar files here)
  rules/iocs   hash, filename and C2 indicators (add your own lists here)
  tools/       YARA-X engine; optional KAPE, winpmem, avml, UAC, THOR Lite
  LICENSES/    licences of the bundled third-party content

Check the kit:  SHA256SUMS lists the hash of every file in this folder.
