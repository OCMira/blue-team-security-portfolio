# Static triage: a signed vendor file matches a broad YARA cue

**Observed 24 December 2026, Melbourne time:** the pinned official Filebeat 9.6.0 Windows executable matches a deliberately broad memory-API-string rule and a separately scoped Filebeat fingerprint. Four labelled harmless framing controls match neither rule. The file matches its checksum-verified vendor ZIP, and Windows reports a **Valid Authenticode signature** from **Elasticsearch, Inc.** at the recorded observation time. This is a trusted-source control, not evidence of process injection or a malware verdict.

This extends the [existing Filebeat lab](../build/filebeat_recovery/case.md). Only static metadata and selected known strings are published. The target was not executed in this stage, modified, uploaded to a scanner, or committed to the repository. Earlier Filebeat transport exercises are separate observed executions. Rafael's independent replay remains pending.

## Evidence and analyst decision

The [machine record](build/evidence.json) binds the local executable's SHA256 and 186,571,040-byte size to the exact member of Elastic's official ZIP, whose SHA512 matches the pinned published sidecar. A separate [Windows signature observation](capture_signature.ps1) is bound to the same executable hash. Neither a package match nor a signature observation establishes benign behaviour or rules out a compromised supplier.

| Static observation | What it supports |
| --- | --- |
| AMD64, PE32+, console subsystem; nine sections | File-format and architecture context only |
| One imported DLL, `kernel32.dll`, with 50 imported symbols | A static import-table observation, not a runtime call trace |
| `VirtualAlloc`, `VirtualProtect`, `CreateThread`, `WriteProcessMemory` strings present | The broad rule's matching condition is satisfied |
| Of those selected names, only `VirtualAlloc` and `CreateThread` appear in the static import table | A string must not be relabelled as an imported or executed API; absence from this table does not exclude dynamic resolution |
| `CreateRemoteThread` absent from the selected ASCII scan | No observation of that string in this exact file; no general behavioural conclusion |
| PE header timestamp is zero | No meaningful build date is inferred |
| Certificate directory present; Windows signature status Valid | Certificate-table presence and Windows trust evaluation are separate checks |

The actual [YARA rules](rules.yar) use the PE module. `Demo_Common_Memory_API_Strings` requires a PE image and any two of four common API strings. It positively matches this trusted-source artifact, showing why it cannot by itself identify malicious memory activity. `Scoped_Filebeat_Build_Fingerprint` requires AMD64 PE structure plus two product strings. It also matches, but is **not an allow rule** and has not been validated across other Filebeat releases or products.

The four controls are explicitly separate from the vendor file: API names in plain text; product strings in plain text; an `MZ` prefix followed by API text without valid PE structure; and a derived 4,096-byte vendor-header prefix without the complete executable or matching full-file content. All return zero matches. Their sizes, hashes and provenance labels are saved, without publishing raw vendor bytes. These controls check framing and recorded evidence; they do not measure detection precision or recall.

**Disposition:** retain the static match as a low-specificity review cue. Do not declare malware, process injection, or safety from these observations. For a real alert, next obtain authorized process ancestry, command-line and endpoint/network activity, the deployment/change context, and the alert's original logic. This exercise does not perform that live investigation or change a detection policy.

Seven extension tests reject changed package/binary identity, wrong signature/publisher, a string incorrectly labelled as an import, private-field injection, invalid offsets, altered control/rule results, unsupported execution/deployment/verdict claims and a fabricated header timestamp. They also compile the real rules and scan the three harmless text controls. The existing parent case retains its 37 standard-library tests; **44 checks pass across the two test suites**. CI does not download or scan the raw vendor executable or revalidate Windows trust; the actual vendor-file scan and Windows observation are saved evidence from the local run.

## Reproduce

Use the [official Windows ZIP](https://artifacts.elastic.co/downloads/beats/filebeat/filebeat-9.6.0-windows-x86_64.zip) and [SHA512 sidecar](https://artifacts.elastic.co/downloads/beats/filebeat/filebeat-9.6.0-windows-x86_64.zip.sha512) already pinned by the parent exercise. Verify the checksum before extraction, keep the archive and binary outside this repository, and use a private Python environment for the pinned dependencies. Do not install a service or run the binary for this static stage.

From this folder, substitute private absolute paths:

```powershell
python -m pip install -r requirements.txt
.\capture_signature.ps1 -Binary C:\private-lab\filebeat-9.6.0-windows-x86_64\filebeat.exe -Output C:\private-lab\signature-observation.json
python analyze.py --binary C:\private-lab\filebeat-9.6.0-windows-x86_64\filebeat.exe --archive C:\private-lab\filebeat-9.6.0-windows-x86_64.zip --checksum C:\private-lab\filebeat-9.6.0-windows-x86_64.zip.sha512 --signature-observation C:\private-lab\signature-observation.json
python -m unittest discover -s tests -v
```

The analyser refuses a different artifact, publisher/trust observation, rule identity or unexpected export field. It does not launch the target. If verification fails, inspect the discrepancy rather than weakening a check or disabling host protection. A future vendor version needs a separately reviewed baseline. There is no malicious-sample corpus, sandbox/dynamic analysis, fleet-scale result, production rule, platform-lab completion or new resume claim here.

References: [YARA Python API](https://yara.readthedocs.io/en/stable/yarapython.html), [YARA PE module](https://yara.readthedocs.io/en/stable/modules/pe.html), [pefile](https://github.com/erocarrera/pefile), [Microsoft PE format and zero timestamps](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format), [Windows signature information](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-authenticodesignature).
