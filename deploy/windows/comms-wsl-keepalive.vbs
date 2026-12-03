' Starts the default WSL distro hidden at Windows logon and keeps it running, so the
' comms relay systemd service is up whenever this PC is logged in.
' Installed to the user's Startup folder. Remove that copy to undo.
CreateObject("WScript.Shell").Run "wsl.exe --exec /usr/bin/sleep infinity", 0, False
