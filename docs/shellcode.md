# CALDERA shellcode support

CALDERA's Sandcat agent supports a `shellcode` extension with a Windows `shellcode_amd64` executor. This project tested that executor but does not include a shellcode ability, adversary, or dashboard scenario. The packaged detection comparison focuses on the five small labs and four APT29 stages.

## Reproduce the basic executor test

Use a disposable Windows VM and a separate Sandcat agent group. On the CALDERA server:

1. Confirm Go is installed and the Sandcat plugin is enabled. The tested lab used CALDERA `5.3.0` and Sandcat commit `0a35cd5`.
2. If this Sandcat revision's `IsAvailable()` checks call `FindProc("VirtualAlloc")` and `FindProc("RtlCopyMemory")` without storing the returned functions, stop CALDERA. Back up each existing `shellcode_windows.go` under `plugins/sandcat/gocat-extensions/execute/shellcode/` and `plugins/sandcat/gocat/execute/shellcode/`. Add `VirtualAlloc = proc` after the successful `VirtualAlloc` lookup and `RtlCopyMemory = proc` before the successful `RtlCopyMemory` lookup returns `true`. The relevant branches should read:

   ```go
   if proc, err := kernel32.FindProc("VirtualAlloc"); err != nil {
       return false
   } else {
       VirtualAlloc = proc
   }
   // In the existing RtlCopyMemory lookup branch:
   if proc, err := ntdll.FindProc("RtlCopyMemory"); err == nil {
       RtlCopyMemory = proc
       return true
   }
   ```

   Review the surrounding code before editing; other revisions may already have a fix. This repaired the executor setup in our lab, not the Calculator sample.
3. Restart CALDERA. In **Agents → Deploy an agent**, request a fresh Windows Sandcat build with the `shellcode` extension and run it on the test VM in its own group. Confirm the agent record lists `shellcode_amd64`. An ordinary Sandcat build lists only `cmd`, `psh`, and `proc` and cannot run this executor.
4. In CALDERA, create a temporary Windows test ability with executor `shellcode_amd64` and command `0xC3` (a single return instruction). Run it on the test group. Check that its link reports success, its output says `Shellcode executed successfully.`, and the agent remains alive. Delete the temporary test when finished.

[Sandcat's extension documentation](https://caldera.readthedocs.io/en/latest/plugins/sandcat/Sandcat-Details.html#extensions) describes how CALDERA builds agents with the `gocat-extensions` header. Existing running agents are not updated by a server-side source edit; download a new agent after the change.

## What the lab established

The `0xC3` ability completed on the Windows test agent. This confirms the basic `shellcode_amd64` executor path worked in that lab; it creates no visible endpoint behavior and is not a detection test. The Calculator shellcode ability caused the agent to exit before CALDERA reported a completed link. A second Calculator sample also crashed, so this project does not claim Calculator execution or a working full shellcode scenario. The S1 alert for the test agent appeared before the Calculator ability ran; it cannot be attributed to that shellcode.

For any future detection comparison, first confirm a completed CALDERA ability link, then correlate Wazuh or S1 evidence to that ability and its execution window. An alert on the agent process alone does not establish shellcode-specific detection.
