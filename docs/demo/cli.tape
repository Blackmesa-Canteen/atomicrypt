# CLI demo: status, then change the TPM2 PIN (add, verify, remove).
# Recorded in the throwaway lab VM (test/vm/lab.sh, saved state "demo");
# the passphrase and PINs typed below belong to that VM only.
# See docs/demo/README.md.
Output docs/demo/cli.gif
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

Type "sudo atomicrypt status --device /dev/vda3"
Sleep 500ms
Enter
Sleep 5s
Type "clear"
Enter
Sleep 500ms
Type "sudo atomicrypt tpm change-pin --device /dev/vda3"
Sleep 500ms
Enter
Sleep 8s
Type "y"
Sleep 3s
Type@80ms "labpass-old"
Enter
# systemd-cryptenroll benchmarks Argon2id before it asks for the PIN
Sleep 12s
Type@120ms "246801"
Enter
Sleep 2s
Type@120ms "246801"
Enter
Sleep 12s
Type@120ms "246801"
Enter
Sleep 15s
