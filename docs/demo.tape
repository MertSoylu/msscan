# Records docs/demo.gif and the TUI screenshots with
# https://github.com/charmbracelet/vhs. Only the local lab is scanned, and
# --provider-base keeps every verification call on the lab's own mocks.
#
#   cargo build --release && export PATH="$PWD/target/release:$PATH"
#   msscan-lab &                   # vulnerable lab on :8001, safe twin on :8002
#   vhs docs/demo.tape
#   gifsicle -O3 --lossy=40 --colors 64 docs/demo.gif -o docs/demo.gif   # ~1 MB
Output docs/demo.gif
Require msscan
Set Shell "bash"
Set FontSize 14
Set Width 1280
Set Height 760
Set Padding 16
Set Framerate 10
Set TypingSpeed 35ms
Set Theme "Catppuccin Mocha"

Type "msscan http://127.0.0.1:8001/ --rate 25 --provider-base http://127.0.0.1:8001"
Sleep 600ms
Enter
Sleep 4s
Screenshot docs/tui-scanning.png
Wait+Screen@90s /scan complete/
Sleep 1.5s
Down
Sleep 700ms
Down
Sleep 700ms
Down
Sleep 1.2s
Screenshot docs/tui-finding.png
Down
Sleep 700ms
Down
Sleep 2.5s
# End on the dashboard; quit off-camera.
Hide
Type "q"
Sleep 2s
