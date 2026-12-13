# Demo recordings

`dashboard.gif` and `cli.gif` are recorded with [VHS](https://github.com/charmbracelet/vhs)
from the tapes in this directory, against the throwaway lab VM from
[`test/vm/lab.sh`](../../test/vm/lab.sh). Nothing runs on the recording machine's disks.
The passphrases and PINs in the tapes exist only in that VM.

## Regenerate

The tapes expect the lab state saved as `demo`: system disk with a passphrase
and TPM2+PIN (`135790`), and a LUKS2 data disk on `/dev/vdb` with the
passphrase `Datapass-Lab-1357` and no crypttab line. Create it once from a
fresh lab VM with `tpm enroll` and `cryptsetup luksFormat /dev/vdb`, then
`lab.sh save demo`.

Before each tape, restore the state, boot the VM (answer the PIN prompt on
the serial console, as `test/e2e/e2e.py` does) and install the binary to
`/usr/local/bin/atomicrypt` in the VM:

```sh
host-spawn bash test/vm/lab.sh restore demo
# boot + install the binary, then from the repo root:
vhs docs/demo/dashboard.tape
```

Restore `demo` again before `vhs docs/demo/cli.tape`.

Recording needs `vhs`, `ttyd` and `ffmpeg`. Waits on the main screen are
fixed `Sleep`s (VHS's `Wait+Screen` does not follow scrolled output); if a
prompt appears late on a slower host, raise them.
