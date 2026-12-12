# Records docs/demo.gif with https://github.com/charmbracelet/vhs
#   cargo run -p msscan-lab &      (vulnerable lab on :8001)
#   vhs docs/demo.tape
Output docs/demo.gif
Set Shell "bash"
Set FontSize 15
Set Width 1300
Set Height 760
Set Theme "Catppuccin Mocha"

Type "msscan http://127.0.0.1:8001/ --rate 25 --provider-base http://127.0.0.1:8001"
Sleep 500ms
Enter
Sleep 12s
Down
Sleep 1s
Down
Sleep 2s
Type "q"
Sleep 3s
