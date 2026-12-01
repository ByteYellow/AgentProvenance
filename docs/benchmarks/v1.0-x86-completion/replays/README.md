# x86 recorded replays

[简体中文](README.zh-CN.md)

Seven recorded cases are ready for the Demo library. Download a `reading` ZIP,
extract it, and open `index.html`. Each package works offline.

| Case | Reading copy | Preserved signed package | Acceptance |
| --- | --- | --- | --- |
| Real Claude Workspace: Read, Edit, Write, Bash, file versions and native events | [harness-reading.zip](workspace/harness-reading.zip) | [harness-derived.zip](workspace/harness-derived.zip) | [Workspace](../workspace-final.json) |
| Browser with Sensor: parallel contexts, restart, receipts, OS links and three HAR attachments | [sensor-on-reading.zip](browser/sensor-on-reading.zip) | [sensor-on-derived.zip](https://raw.githubusercontent.com/ByteYellow/AgentProvenance/541b33cabec7af3028a54b64ae421931ef690775/docs/benchmarks/v1.0-x86-completion/replays/browser/sensor-on-derived.zip) | [Browser](../browser-final.json) |
| Browser interrupted-operation recovery: both generations, saved outcomes and native events | [crash-recovery-reading.zip](browser/crash-recovery-reading.zip) | — | [Browser](../browser-final.json) |
| Kata/QEMU real Claude Workspace | [harness-reading.zip](kata/harness-reading.zip) | [harness-derived.zip](kata/harness-derived.zip) | [Kata](../kata-final.json) |
| Kata/QEMU first Guest boot | [boot-1-reading.zip](kata/boot-1-reading.zip) | [boot-1-derived.zip](kata/boot-1-derived.zip) | [Offline delivery](../kata-offline-final.json) |
| Kata/QEMU rebuilt Guest | [boot-2-reading.zip](kata/boot-2-reading.zip) | [boot-2-derived.zip](kata/boot-2-derived.zip) | [Offline delivery](../kata-offline-final.json) |
| Kata/QEMU Workspace contract | [contract-reading.zip](kata/contract-reading.zip) | [contract-derived.zip](kata/contract-derived.zip) | [Kata](../kata-final.json) |

[manifest.json](manifest.json) lists each filename, Run, full capture/export source
SHA and file SHA-256. [SHA256SUMS](SHA256SUMS) covers the complete handoff.
[verification.json](verification.json) records seven offline reader checks, six
signature checks and the decoded-content privacy review.

The six signed packages retain their original bytes. Their unsigned reading
copies preserve the evidence shards, catalog and record selection; only the
delivery banner and file inventory change. The conversion is reproducible with
[make_reading_copy.py](make_reading_copy.py).

The recovery reader was exported from the saved Sensor store and both existing
Browser transcripts. Its second generation has eight verified receipts and
1,322 OS relations. The interrupted first generation remains unsealed; its
unfinished operation remains `unknown`. This fixture disabled screenshots and
HAR capture. The Sensor-on case supplies its three recorded HAR attachments.

## Verify a single replay

The published examples include exporter public keys. Credentials and private keys stay on the x86 machine.
From this `replays/` directory, check the Workspace package against its recorded
digest and verify its signature using the example's exporter public key:

```sh
grep -F '  workspace/harness-derived.zip' SHA256SUMS | sha256sum -c -
agentprov-verify --trust-policy workspace/harness-recipient-trust.json workspace/harness-derived.zip
```

On macOS, replace `sha256sum -c -` with `shasum -a 256 -c -`. To check every
file, including the archived Browser package, see [Verify the handoff](../README.md#verify-the-handoff).
