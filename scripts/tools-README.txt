Optional third-party collectors
===============================

The collector works without anything here except yara-x/ (already included).
Place these if you have them; categories that need a missing tool are skipped.

  yara-x/yr(.exe)              YARA-X engine (included)
  winpmem/                     WinPmem memory acquisition (included in Windows x64 kits)
  avml/                        AVML memory acquisition (included in Linux kits)
  thor-lite/                   Nextron THOR Lite with your licence file. Free, but
                               needs registration and may not be redistributed,
                               so it is not included. Check the command-line
                               flags in the profiles against your THOR version.
  KAPE/kape.exe                Kroll KAPE (raw NTFS triage: $MFT, $J, locked files)
  uac/uac                      Unix-like Artifacts Collector
  autorunsc64.exe              Sysinternals Autoruns
