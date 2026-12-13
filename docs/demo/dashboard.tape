# Dashboard demo: datadisk auto-unlock from the full-screen view.
# Recorded in the throwaway lab VM (test/vm/lab.sh, saved state "demo");
# the passphrase typed below belongs to that VM only. See docs/demo/README.md.
Output docs/demo/dashboard.gif
Require ssh
Set Shell bash
Set FontSize 14
Set Width 1200
Set Height 720
Set TypingSpeed 50ms
Set Padding 16
# Main-screen waits use Sleep: VHS's Wait+Screen does not follow scrolled output.

Hide
Type "ssh -t -i ~/.local/share/atomicrypt-lab/id_lab -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR root@127.0.0.1"
Enter
Wait+Screen@20s /#/
Type "export PS1='$ ' && clear"
Enter
Sleep 1s
Show

Type "sudo atomicrypt"
Sleep 500ms
Enter
Wait+Screen@20s /LUKS volumes/
Sleep 3s
Down
Sleep 2s
Enter
Sleep 2s
Down
Sleep 500ms
Down
Sleep 1s
Enter
Sleep 8s
Type "y"
Sleep 3s
Type@80ms "Datapass-Lab-1357"
Enter
Sleep 15s
Enter
Wait+Screen@20s /LUKS volumes/
Sleep 1s
Down
Sleep 4s
Type "q"
Sleep 1s
