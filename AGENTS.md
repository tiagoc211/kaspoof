# AGENTS.md — hwid-lab agent notes

## T3 Code test environment: DESKTOP

- The T3 Code project has a linked remote machine labelled `DESKTOP`
  (`DESKTOP-QZKH2G2` in `t3_environment_links`, status reachable, full-access).
- Use DESKTOP to run OpenCode with model `opencode-go/deepseek-v4.1-flash` for
  testing and end-to-end tests of the app (builds, driver install/remove,
  identity checks, reboot cycles).
- Operate it through a **separate top-level T3 Code thread on the linked
  environment**, not a delegated subagent of the current thread. Create it with
  `t3_thread_launch` (`environmentId` = the linked DESKTOP environment,
  `projectId` = `b030373b-5a6b-4598-a457-a077ea8e09a3` (`hwid-lab`,
  `C:\Users\costa\hwid-lab`), `modelSelection` = `{instanceId: "opencode",
  model: "opencode-go/deepseek-v4.1-flash"}`), then drive it with
  `t3_thread_send` and `t3_thread_wait`. `delegate_task` creates a subagent tied
  to this thread, which is not what we want for DESKTOP.
- The user may link another machine's project; `t3_project_list` on the
  environment shows existing workspace roots.
- The agent may reboot DESKTOP when a test requires it. Run `shutdown.exe` in the
  foreground so scheduling completes (`& shutdown.exe /r /t 10 /f`), not
  detached via `Start-Process`: the agent runner can reap a detached child
  before it schedules the restart. A reboot stops at the Windows sign-in
  screen; the user will sign in again. The T3 environment is not reachable
  until the user has logged back in, so end the turn and wait for the user
  after triggering a reboot.
- File transfer to DESKTOP uses the temporary LAN relay
  `http://192.168.1.71:8765` (`runs/realhw/relay_server.py`, staged files in
  `runs/realhw/relay-stage/`, token in the script), verified by SHA-256.
  Raw identifiers stay local under `runs/` and are never printed.
