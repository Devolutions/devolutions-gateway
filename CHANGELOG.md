# Changelog

This document provides a list of notable changes introduced in Devolutions Gateway service, installer and Jetsocat.

## 2027.1.0 (2026-12-09)

### Security

- _dgw_: allowlist recording file name characters ([#2113](https://github.com/Devolutions/devolutions-gateway/issues/2113)) ([c31ea8311c](https://github.com/Devolutions/devolutions-gateway/commit/c31ea8311cdb343cf8f508544b76104a806729d9)) ([DGW-476](https://devolutions.atlassian.net/browse/DGW-476))

  The recording pull endpoints now accept only the ASCII letters, digits, `-`, `_` and `.` that Gateway uses to name recording files.

- _installer,agent-installer_: lock down the data folder ([#2168](https://github.com/Devolutions/devolutions-gateway/issues/2168)) ([1b90503e48](https://github.com/Devolutions/devolutions-gateway/commit/1b90503e483fb6bb198bc3bad6b71e8017d6d279)) ([#2172](https://github.com/Devolutions/devolutions-gateway/issues/2172)) ([1994291901](https://github.com/Devolutions/devolutions-gateway/commit/199429190183be5096e3630602add30995937b6a)) ([#2173](https://github.com/Devolutions/devolutions-gateway/issues/2173)) ([7a16818c33](https://github.com/Devolutions/devolutions-gateway/commit/7a16818c33b3a2cb9dd026682463914509617d3a)) ([#2180](https://github.com/Devolutions/devolutions-gateway/issues/2180)) ([0e65dc2637](https://github.com/Devolutions/devolutions-gateway/commit/0e65dc2637f29d8e84dbfd326ce887960f5ca2a0)) ([#2190](https://github.com/Devolutions/devolutions-gateway/issues/2190)) ([ebbaff8584](https://github.com/Devolutions/devolutions-gateway/commit/ebbaff8584d64d0fd636c89ae43c5c5ba9b081ae)) ([DGW-478](https://devolutions.atlassian.net/browse/DGW-478)) ([DGW-504](https://devolutions.atlassian.net/browse/DGW-504))

  The installers now refuse an install, upgrade, repair or feature change, before changing anything, when `%ProgramData%\Devolutions` or the product folder below it is a link or a file, can't be read, or is owned by an account other than SYSTEM, TrustedInstaller or an administrator, or when another account can replace `%ProgramData%\Devolutions` or an entry in it.
  The Agent installer also refuses when a file or folder inside its data folder has such an owner, and a full uninstall is never refused.
  They reset the folder's owner and permissions without following links and remove the write access they gave LOCAL SERVICE.
  The Gateway installer also no longer lets `BUILTIN\Users` read the Gateway folder, which holds recordings and private keys; the Agent folder stays readable by Users.

- _agent_: [**breaking**] restrict PEDM and package broker pipe access ([#2086](https://github.com/Devolutions/devolutions-gateway/issues/2086)) ([028630738e](https://github.com/Devolutions/devolutions-gateway/commit/028630738e8f824513fc3d1196ad0e8d33f05dcf)) ([#2029](https://github.com/Devolutions/devolutions-gateway/issues/2029)) ([6f0de8992e](https://github.com/Devolutions/devolutions-gateway/commit/6f0de8992ece6cdeb4c245801991d3bc05f7a7f9)) ([DGW-541](https://devolutions.atlassian.net/browse/DGW-541))

  The PEDM and package broker pipes now grant clients only the access they need, and PEDM clients shipped with the Agent check that the pipe is served by the Devolutions Agent service.
  Remote Desktop Manager must be updated to keep using PEDM, and package broker clients must open the pipe with `GENERIC_READ | FILE_WRITE_DATA`, as `Devolutions.Now.Policy.Client` does starting with the release that includes Devolutions/now-libraries#114.
  When every connection slot is in use, the package broker replies `503 Service Unavailable` with a `Retry-After` header instead of leaving the pipe busy; past 16 pending busy replies, it disconnects further clients without a reply, and they should retry later.

- _agent_: secure DesktopAgent single-instance messaging ([#2085](https://github.com/Devolutions/devolutions-gateway/issues/2085)) ([0fedb2c720](https://github.com/Devolutions/devolutions-gateway/commit/0fedb2c72022aea412c31878e1e6c457dff7919c)) ([DGW-542](https://devolutions.atlassian.net/browse/DGW-542))

  The tray application now forwards launch arguments to its running instance over a private channel restricted to the same user in the same session, replacing .NET Remoting.

- _agent_: isolate elevated package broker runs from the requesting user ([#2036](https://github.com/Devolutions/devolutions-gateway/issues/2036)) ([8dd59fddce](https://github.com/Devolutions/devolutions-gateway/commit/8dd59fddce71302f2c322edaf4610f65cb7569b5)) ([#2225](https://github.com/Devolutions/devolutions-gateway/issues/2225)) ([4c125bb8f3](https://github.com/Devolutions/devolutions-gateway/commit/4c125bb8f3a7642e3fc7b4d2451892fef3812750)) ([#2226](https://github.com/Devolutions/devolutions-gateway/issues/2226)) ([726b5bc408](https://github.com/Devolutions/devolutions-gateway/commit/726b5bc408dfc6049b0f6d064fdc7e6e2df4a513)) ([#2248](https://github.com/Devolutions/devolutions-gateway/issues/2248)) ([abb1f526b9](https://github.com/Devolutions/devolutions-gateway/commit/abb1f526b9e77760ba576c5f1aeb7eb5e5d2c0e2)) ([#2264](https://github.com/Devolutions/devolutions-gateway/issues/2264)) ([7faa510e7b](https://github.com/Devolutions/devolutions-gateway/commit/7faa510e7b29c4203ecc1c66dc744fbf1f1adfdf)) ([#2265](https://github.com/Devolutions/devolutions-gateway/issues/2265)) ([b4627899c5](https://github.com/Devolutions/devolutions-gateway/commit/b4627899c5692d1cea32c9b614c0740fc70260ba)) ([DGW-501](https://devolutions.atlassian.net/browse/DGW-501)) ([DGW-509](https://devolutions.atlassian.net/browse/DGW-509)) ([DGW-515](https://devolutions.atlassian.net/browse/DGW-515)) ([DGW-516](https://devolutions.atlassian.net/browse/DGW-516))

  Elevated package operations run without a UAC prompt, so they no longer take what the requesting user controls: they get the machine environment, a private temporary profile and machine-wide package sources only, and other processes the broker starts no longer inherit their output pipes.
  Elevated Chocolatey operations run as LocalSystem, since Chocolatey otherwise reloads the user's environment, and what an elevated run creates is owned by SYSTEM or the Administrators group.
  Elevated WinGet operations and elevated PowerShell 7 uninstalls still run with the requester's token, so the requester's registry environment, certificate store and known folders still reach them, and a process another Agent component starts while an operation launches can still inherit that operation's output pipe.
  Elevated runs are refused when a custom install location, a module folder or a package cache is writable by non-administrators, elevated Windows PowerShell operations and PowerShell 7 installs and updates are refused, and the broker never uninstalls the Devolutions Agent.

- _agent_: run only the package operations that policy describes ([#2224](https://github.com/Devolutions/devolutions-gateway/issues/2224)) ([f697b5c0e8](https://github.com/Devolutions/devolutions-gateway/commit/f697b5c0e89ef877cd8e27739bd9e0cf9184961f)) ([#2261](https://github.com/Devolutions/devolutions-gateway/issues/2261)) ([a646146657](https://github.com/Devolutions/devolutions-gateway/commit/a646146657e6a58bf7eb589b4267edd5e25a0919)) ([#2260](https://github.com/Devolutions/devolutions-gateway/issues/2260)) ([f7d60cfdb5](https://github.com/Devolutions/devolutions-gateway/commit/f7d60cfdb53550b70cd23e0c553ee0761cf514b0)) ([#2262](https://github.com/Devolutions/devolutions-gateway/issues/2262)) ([13f3886660](https://github.com/Devolutions/devolutions-gateway/commit/13f3886660da1e05d39ba3b3239075fc85187165)) ([DGW-500](https://devolutions.atlassian.net/browse/DGW-500)) ([DGW-529](https://devolutions.atlassian.net/browse/DGW-529))

  The broker now refuses requests whose custom parameters change the package source, update every package, or act machine-wide without asking for the machine scope, and refuses Scoop updates requested locally, while a Scoop update that an authority grants remotely still runs.
  Chocolatey upgrades now fail for packages that aren't installed, so an update-only rule can't install one, and an elevated WinGet update requires a machine-wide installation that only administrators can change.
  Updates through other package managers, such as pip, npm or Cargo, still install a package that is absent.

### Features

- _dgw_: run AI analysis of a recording as a task ([#2044](https://github.com/Devolutions/devolutions-gateway/issues/2044)) ([42960da367](https://github.com/Devolutions/devolutions-gateway/commit/42960da36753b8e479f4784939f34450ef662744)) ([#2041](https://github.com/Devolutions/devolutions-gateway/issues/2041)) ([e7af9b3951](https://github.com/Devolutions/devolutions-gateway/commit/e7af9b395115a9aafe15603156ed7cdf293c1e58)) ([#2043](https://github.com/Devolutions/devolutions-gateway/issues/2043)) ([1596be25d1](https://github.com/Devolutions/devolutions-gateway/commit/1596be25d13092329b16ca3eed585565c6f38c89)) ([#2058](https://github.com/Devolutions/devolutions-gateway/issues/2058)) ([e159439367](https://github.com/Devolutions/devolutions-gateway/commit/e1594393677152aec362f07ac6d1bcaf44dbfa73)) ([#2118](https://github.com/Devolutions/devolutions-gateway/issues/2118)) ([41c78e45e2](https://github.com/Devolutions/devolutions-gateway/commit/41c78e45e25e4800ccdb326d7af431c41c8377e8)) ([#2130](https://github.com/Devolutions/devolutions-gateway/issues/2130)) ([64ea2d391f](https://github.com/Devolutions/devolutions-gateway/commit/64ea2d391fcbcd93df260dcdb291b78934a77164)) ([#2210](https://github.com/Devolutions/devolutions-gateway/issues/2210)) ([040e7af967](https://github.com/Devolutions/devolutions-gateway/commit/040e7af967bdbdfee84ac9640459e10a46d318d1)) ([DGW-462](https://devolutions.atlassian.net/browse/DGW-462))

  A provisioner such as DVLS can now have an AI model analyze a recording with `PUT /jet/tasks/recording-ai-analysis/{task_id}` and follow it with `GET` on the same route.
  The analysis supports OpenAI, Anthropic, Mistral, Gemini and OpenAI-compatible endpoints, is written in the requested language with a summary, and is added to the recording as `ai-analysis-0.slog`, where each action may carry a best-effort `impact` rating and a `sensitiveData` flag, left out when the model gives no valid value.
  The API key is stored encrypted in memory, decrypted only to call the provider, and never written to disk.

- _dgw_: search recording logs ([#2112](https://github.com/Devolutions/devolutions-gateway/issues/2112)) ([577087c00b](https://github.com/Devolutions/devolutions-gateway/commit/577087c00b24ab803bce2b7d632665cac1859df5)) ([#2137](https://github.com/Devolutions/devolutions-gateway/issues/2137)) ([0467406c73](https://github.com/Devolutions/devolutions-gateway/commit/0467406c731637e67892320ca826a2427c879f04)) ([#2150](https://github.com/Devolutions/devolutions-gateway/issues/2150)) ([2639960f9f](https://github.com/Devolutions/devolutions-gateway/commit/2639960f9f483aa42657f36a453c8dbae174d61e)) ([DGW-463](https://devolutions.atlassian.net/browse/DGW-463))

  `POST /jet/jrec/search` finds text in the `.slog` logs of recordings, including AI analysis and Active Directory Console logs, without downloading them, and returns its results in pages.
  It requires the new `gateway.recordings.search` scope.

- _dgw_: drop unchanged frames from finished recordings ([#2060](https://github.com/Devolutions/devolutions-gateway/issues/2060)) ([9036cf1572](https://github.com/Devolutions/devolutions-gateway/commit/9036cf1572e67234ab4cf04c65434d6b35ac9126)) ([DGW-543](https://devolutions.atlassian.net/browse/DGW-543))

  After remuxing a WebM recording, Gateway re-encodes it with only the frames whose picture changed, and keeps the result when it is smaller.
  Idle recordings shrink to a few percent of their size.

- _dgw_: list and retrieve retained log files ([#2185](https://github.com/Devolutions/devolutions-gateway/issues/2185)) ([3a21b56297](https://github.com/Devolutions/devolutions-gateway/commit/3a21b56297c36a9b38c06ff11a72c39d7f6dcafc)) ([DGW-555](https://devolutions.atlassian.net/browse/DGW-555)) ([DVLS-15665](https://devolutions.atlassian.net/browse/DVLS-15665))

  `GET /jet/diagnostics/logs/files` lists the retained Gateway log files, and `GET /jet/diagnostics/logs/files/{name}` retrieves one.
  Both require the `gateway.diagnostics.read` scope.

- _dgw,webapp_: report the end and failures of a recording promptly ([#2116](https://github.com/Devolutions/devolutions-gateway/issues/2116)) ([577669f91b](https://github.com/Devolutions/devolutions-gateway/commit/577669f91ba7efa5cb656007d3dbcc5a0e923c5b)) ([#2121](https://github.com/Devolutions/devolutions-gateway/issues/2121)) ([352312ee16](https://github.com/Devolutions/devolutions-gateway/commit/352312ee1654d65fea0000a7a2008410ad8e1a0a)) ([#2084](https://github.com/Devolutions/devolutions-gateway/issues/2084)) ([7bcba41ee1](https://github.com/Devolutions/devolutions-gateway/commit/7bcba41ee1b7161eaa3d74ca4f0792dd2d8b7d1b)) ([#2181](https://github.com/Devolutions/devolutions-gateway/issues/2181)) ([a3264f3402](https://github.com/Devolutions/devolutions-gateway/commit/a3264f3402fc772e96dfea3185ed75409f70d7f9)) ([DGW-452](https://devolutions.atlassian.net/browse/DGW-452)) ([DGW-477](https://devolutions.atlassian.net/browse/DGW-477)) ([HB-9197](https://devolutions.atlassian.net/browse/HB-9197))

  A producer that closes its push with code 4011, as the web recorders now do on `stop()`, ends the recording at once, so live viewers see it end without waiting for the reconnection window or a connection error.
  `WebMRecorder` also calls an optional `onError` callback when the recording fails mid-session, so a host can end a session whose recording is required.

- _dgw,video-player,shadow-player,multi-video-player_: expose playback control APIs and keep the declared timeline ([#2077](https://github.com/Devolutions/devolutions-gateway/issues/2077)) ([a490d89821](https://github.com/Devolutions/devolutions-gateway/commit/a490d898214c2e1d9353005534ab43ba0b6f497a)) ([#2082](https://github.com/Devolutions/devolutions-gateway/issues/2082)) ([7d27075f1f](https://github.com/Devolutions/devolutions-gateway/commit/7d27075f1fa1fb04c1aaa672252c6e09c2909faf)) ([#2206](https://github.com/Devolutions/devolutions-gateway/issues/2206)) ([e64eeba69a](https://github.com/Devolutions/devolutions-gateway/commit/e64eeba69a4f65617cb3c649f0b7dd812672c4bb)) ([DGW-452](https://devolutions.atlassian.net/browse/DGW-452)) ([DVLS-15833](https://devolutions.atlassian.net/browse/DVLS-15833))

  The saved-recording player exposes seeking, resuming and recording-relative time events, and the live player exposes its controls and readiness callbacks, so consumers no longer reach into private player internals.
  Playback no longer drifts when a recording declares clip durations longer than its media.

- _webapp_: prompt for credentials when connecting ([#2216](https://github.com/Devolutions/devolutions-gateway/issues/2216)) ([28ea4674d0](https://github.com/Devolutions/devolutions-gateway/commit/28ea4674d034ccdf1f156df3c24fdf7455c861e3)) ([#2218](https://github.com/Devolutions/devolutions-gateway/issues/2218)) ([814402c7c6](https://github.com/Devolutions/devolutions-gateway/commit/814402c7c6c6ffd7aabd89e9bb6ef75836c04557))

  The RDP, VNC and ARD forms no longer collect credentials up front: a dialog asks for them during the connection and shows only the fields the server needs.
  An `.rdp` file still supplies its own credentials without a prompt.

- _webapp_: add ARD control modes and curtain ([#2174](https://github.com/Devolutions/devolutions-gateway/issues/2174)) ([2cc8ebc60a](https://github.com/Devolutions/devolutions-gateway/commit/2cc8ebc60a9f3b0d9b79ca5a66f2e55c17aec203))

  ARD sessions can observe, share or take exclusive control of the Mac, chosen at connection or from the toolbar, and the toolbar can curtain the Mac's screen with a message.

- _installer_: make the ngrok native client address optional ([#2080](https://github.com/Devolutions/devolutions-gateway/issues/2080)) ([4a37d66d28](https://github.com/Devolutions/devolutions-gateway/commit/4a37d66d28907b2c4f557f5a3086cdd9932b4c12)) ([DGW-465](https://devolutions.atlassian.net/browse/DGW-465))

  ngrok can now be set up for browser-only access without a TCP address, including on ngrok Free.

- _agent_: enroll a device identity with an authority ([#2000](https://github.com/Devolutions/devolutions-gateway/issues/2000)) ([1c51c7752a](https://github.com/Devolutions/devolutions-gateway/commit/1c51c7752abeab9857634f5f9f545dc82559469a)) ([#2159](https://github.com/Devolutions/devolutions-gateway/issues/2159)) ([3187467093](https://github.com/Devolutions/devolutions-gateway/commit/3187467093802969a30ed41432d0ab5d1686f157)) ([#2166](https://github.com/Devolutions/devolutions-gateway/issues/2166)) ([057cd64697](https://github.com/Devolutions/devolutions-gateway/commit/057cd64697d55a68ec3d19b215fb5518d670aee9)) ([#2170](https://github.com/Devolutions/devolutions-gateway/issues/2170)) ([c718be604a](https://github.com/Devolutions/devolutions-gateway/commit/c718be604acc72469ab540986bf33c730891c4f5)) ([#2177](https://github.com/Devolutions/devolutions-gateway/issues/2177)) ([db8227832d](https://github.com/Devolutions/devolutions-gateway/commit/db8227832df7d28dce530ae64bc3effdbc4ab0c4)) ([#2209](https://github.com/Devolutions/devolutions-gateway/issues/2209)) ([50a29acd0f](https://github.com/Devolutions/devolutions-gateway/commit/50a29acd0f9ff942498be27e12d9a5c2d5e2e44b)) ([DGW-478](https://devolutions.atlassian.net/browse/DGW-478)) ([DGW-479](https://devolutions.atlassian.net/browse/DGW-479))

  Devolutions Agent can now obtain a device identity and certificate from an authority such as Devolutions Server, renew it on its own, and keep an authenticated gRPC channel to the authority.
  One enrollment token enrolls several machines, up to the use limit and expiry the authority sets for it; pass it with `identity enroll -`, or to the installer through a file named by the `IDENTITY_ENROLLMENT_TOKEN_FILE` property, which keeps the token off the msiexec command line.

- _agent,agent-installer_: add macOS installer package ([#2192](https://github.com/Devolutions/devolutions-gateway/issues/2192)) ([86d84a6687](https://github.com/Devolutions/devolutions-gateway/commit/86d84a6687538aad3bc57525d3d9a48d41403742)) ([DGW-544](https://devolutions.atlassian.net/browse/DGW-544))

  Devolutions Agent now runs on macOS as a root launchd daemon, installed from separate arm64 and x64 packages.
  PowerShell Universal jobs require Microsoft's macOS PowerShell package.

- _agent_: support elevated NOW execution ([#2191](https://github.com/Devolutions/devolutions-gateway/issues/2191)) ([cbc49bece1](https://github.com/Devolutions/devolutions-gateway/commit/cbc49bece196596f42b402f6bc459b48833868c4)) ([DGW-545](https://devolutions.atlassian.net/browse/DGW-545))

  NOW Run, Process, Batch, Windows PowerShell and PowerShell 7 executions can now run elevated through UAC, and a denied consent is reported instead of falling back to a standard execution.

- _agent_: add virtual channel and device redirector diagnostics ([#2193](https://github.com/Devolutions/devolutions-gateway/issues/2193)) ([10e7a6f57e](https://github.com/Devolutions/devolutions-gateway/commit/10e7a6f57e94a6df5a410cb5bb0864c33b111958)) ([#2208](https://github.com/Devolutions/devolutions-gateway/issues/2208)) ([556e026c94](https://github.com/Devolutions/devolutions-gateway/commit/556e026c9415ef4bcb672f102ff1049b7ac327dc)) ([DGW-546](https://devolutions.atlassian.net/browse/DGW-546))

  A hidden tray menu item, shown with Ctrl+right-click, checks whether dynamic virtual channels, the Remote Desktop device redirector and its services work in the current remote session.
  When the session feature is enabled and the device redirector is missing in an RDP session, the tray shows a notification.

- _agent_: add UniGetUI device management ([#2194](https://github.com/Devolutions/devolutions-gateway/issues/2194)) ([da3890c858](https://github.com/Devolutions/devolutions-gateway/commit/da3890c858167826e737d780441daa0a8da98c4e)) ([#2197](https://github.com/Devolutions/devolutions-gateway/issues/2197)) ([8f8433ddab](https://github.com/Devolutions/devolutions-gateway/commit/8f8433ddab2f3a4ff325f1d0943a28914924b511)) ([#2198](https://github.com/Devolutions/devolutions-gateway/issues/2198)) ([2eb28c56e2](https://github.com/Devolutions/devolutions-gateway/commit/2eb28c56e24423c3e6759046d1cc8a8dfc256222)) ([#2199](https://github.com/Devolutions/devolutions-gateway/issues/2199)) ([f05f3e71f8](https://github.com/Devolutions/devolutions-gateway/commit/f05f3e71f86db416edb887611cb282d4c1f7cda9)) ([#2200](https://github.com/Devolutions/devolutions-gateway/issues/2200)) ([3d4b406496](https://github.com/Devolutions/devolutions-gateway/commit/3d4b4064963836732a3606e1695d409885a23c36)) ([#2201](https://github.com/Devolutions/devolutions-gateway/issues/2201)) ([17c2e144d8](https://github.com/Devolutions/devolutions-gateway/commit/17c2e144d8b4665363a6a28fb680f898072f3334)) ([#2213](https://github.com/Devolutions/devolutions-gateway/issues/2213)) ([9cdeece13d](https://github.com/Devolutions/devolutions-gateway/commit/9cdeece13dd3294bfb7f1140c510814bdc88dd97)) ([#2220](https://github.com/Devolutions/devolutions-gateway/issues/2220)) ([fa51237917](https://github.com/Devolutions/devolutions-gateway/commit/fa51237917568404f413f7d532d6689add4fc167)) ([#2222](https://github.com/Devolutions/devolutions-gateway/issues/2222)) ([394893a1c6](https://github.com/Devolutions/devolutions-gateway/commit/394893a1c641f1a29e4825d5c9f1b65523ad63eb)) ([#2236](https://github.com/Devolutions/devolutions-gateway/issues/2236)) ([baad4f97cd](https://github.com/Devolutions/devolutions-gateway/commit/baad4f97cd8c7538105176ed134a050aef2ec6e0)) ([#2249](https://github.com/Devolutions/devolutions-gateway/issues/2249)) ([62ca95bed3](https://github.com/Devolutions/devolutions-gateway/commit/62ca95bed3c21a858fcd6afbc96de8cd43eeb2f5)) ([#2250](https://github.com/Devolutions/devolutions-gateway/issues/2250)) ([affe5f2e1b](https://github.com/Devolutions/devolutions-gateway/commit/affe5f2e1b1c5d7fe57df5eeab204604391e5855)) ([#2251](https://github.com/Devolutions/devolutions-gateway/issues/2251)) ([72971633fe](https://github.com/Devolutions/devolutions-gateway/commit/72971633fe044a710578f2ec80fa88a5584dbd67)) ([#2252](https://github.com/Devolutions/devolutions-gateway/issues/2252)) ([af46a5da81](https://github.com/Devolutions/devolutions-gateway/commit/af46a5da811c54ca8ec06f155653cc4ba5c99d9d)) ([#2253](https://github.com/Devolutions/devolutions-gateway/issues/2253)) ([010c443a91](https://github.com/Devolutions/devolutions-gateway/commit/010c443a915fde03142a49432372f4867b157803)) ([#2273](https://github.com/Devolutions/devolutions-gateway/issues/2273)) ([9ac5eff7bb](https://github.com/Devolutions/devolutions-gateway/commit/9ac5eff7bbc2d1ba155d690ca7f9666ce39c6194)) ([RDMW-24943](https://devolutions.atlassian.net/browse/RDMW-24943)) ([AI-219](https://devolutions.atlassian.net/browse/AI-219)) ([DGW-521](https://devolutions.atlassian.net/browse/DGW-521)) ([DGW-522](https://devolutions.atlassian.net/browse/DGW-522)) ([DGW-539](https://devolutions.atlassian.net/browse/DGW-539))

  The Agent now discovers signed UniGetUI instances, reports each user's package inventory per package manager, and runs the package operations an authority such as Devolutions Server sends, through single-use package broker grants.
  Inventory reports whether each package is installed machine-wide or for the user when the Agent can prove it, and the Agent asks UniGetUI to rescan after a remote operation before reporting its result.
  A journal keeps an operation from running twice, its outcome comes from the package manager's own exit code, and an outcome the Agent can't establish is reported as `UNKNOWN`.
  This requires matching Devolutions Server and UniGetUI versions, and version 2026.12.3 of the `Devolutions.Agent.Channel` package.

- _agent_: deliver the software catalog to UniGetUI ([#2255](https://github.com/Devolutions/devolutions-gateway/issues/2255)) ([2203584409](https://github.com/Devolutions/devolutions-gateway/commit/2203584409fa3e8eb72dbc4099e90357f5d7c018)) ([DGW-523](https://devolutions.atlassian.net/browse/DGW-523))

  The Agent now writes the software catalog that Devolutions Server or Remote Desktop Manager publishes to `%ProgramData%\Devolutions\UniGetUI`, where UniGetUI reads it, and refuses a revision older than the one the same authority last applied; with several authorities, the catalog applied last is the one UniGetUI reads.

- _dgw,agent,jetsocat_: enable post-quantum TLS ([#2267](https://github.com/Devolutions/devolutions-gateway/issues/2267)) ([0f2691adfe](https://github.com/Devolutions/devolutions-gateway/commit/0f2691adfe3233aaaa0eb4455dfb6172c65a9754)) ([DGW-547](https://devolutions.atlassian.net/browse/DGW-547))

  Gateway, Agent and Jetsocat now negotiate the hybrid post-quantum `X25519MLKEM768` key exchange, using AWS-LC for TLS and QUIC.

### Bug Fixes

- _dgw_: [**breaking**] listen on IPv6 for wildcard hosts on Linux ([#2128](https://github.com/Devolutions/devolutions-gateway/issues/2128)) ([a99429804b](https://github.com/Devolutions/devolutions-gateway/commit/a99429804b1366c93281cac334c95fb074e78cd7)) ([DGW-548](https://devolutions.atlassian.net/browse/DGW-548))

  A `*` internal URL now creates both the `0.0.0.0` and the `[::]` listeners on Linux, as documented, and every IPv6 listener is now IPv6-only.
  An existing `[::]` listener on Linux therefore stops accepting IPv4 connections: use `*`, or add a `0.0.0.0` listener, to keep serving IPv4.

- _dgw,jetsocat_: stop leaking detached tasks ([#2148](https://github.com/Devolutions/devolutions-gateway/issues/2148)) ([e6587f20dd](https://github.com/Devolutions/devolutions-gateway/commit/e6587f20dd159878979f83e7d733989f7e6854be)) ([DGW-549](https://devolutions.atlassian.net/browse/DGW-549))

  Gateway and Jetsocat no longer leak a few kilobytes per accepted connection, which made an idle Gateway probed by Kubernetes grow by about 16 MiB a day.

- _dgw_: connect to ngrok through its current agent endpoint ([#2176](https://github.com/Devolutions/devolutions-gateway/issues/2176)) ([c8ebb9f9c1](https://github.com/Devolutions/devolutions-gateway/commit/c8ebb9f9c1f48105f44ac5e000af3032704b9bab)) ([DGW-550](https://devolutions.atlassian.net/browse/DGW-550))

  Gateway now connects to `connect.ngrok-agent.com`, the endpoint ngrok documents for firewall allowlists, instead of the legacy `tunnel.ngrok.com`.

- _dgw_: start a live-edge shadow viewer's timeline at its first live frame ([#2256](https://github.com/Devolutions/devolutions-gateway/issues/2256)) ([24528c4c76](https://github.com/Devolutions/devolutions-gateway/commit/24528c4c765786edffd8252981337b5bc3579aa3)) ([DGW-551](https://devolutions.atlassian.net/browse/DGW-551))

  A viewer that joins a live recording after a still period no longer stays behind the live edge.

- _agent_: keep the NOW channel available and in sync ([#2096](https://github.com/Devolutions/devolutions-gateway/issues/2096)) ([2b103e50e5](https://github.com/Devolutions/devolutions-gateway/commit/2b103e50e50ed22ca8c74e460e611a4b56456fd7)) ([#2156](https://github.com/Devolutions/devolutions-gateway/issues/2156)) ([c9943d925a](https://github.com/Devolutions/devolutions-gateway/commit/c9943d925a3bc8b075fa690771ac661790fe470e)) ([#2204](https://github.com/Devolutions/devolutions-gateway/issues/2204)) ([80b4b831df](https://github.com/Devolutions/devolutions-gateway/commit/80b4b831df992c327e5e57d224c4242b396c16ba)) ([DGW-552](https://devolutions.atlassian.net/browse/DGW-552))

  NOW stays available across Agent restarts, RDP reconnects and transport failures, and heartbeats now flow periodically even on a busy channel.
  The Agent always answers capability requests with the negotiated capability set, closes the channel instead of dropping messages, ends attached executions with their channel, except elevated ones, which can outlive it, and logs NOW message contents only at `debug` level.

- _agent_: find Store pwsh and fix PowerShell arguments ([#2175](https://github.com/Devolutions/devolutions-gateway/issues/2175)) ([e382917aba](https://github.com/Devolutions/devolutions-gateway/commit/e382917aba361851a787217bbb81758ac3a8847c)) ([DGW-553](https://devolutions.atlassian.net/browse/DGW-553))

  The package broker now finds PowerShell 7 installed from the Microsoft Store, and PowerShell update and uninstall operations no longer fail on parameters the cmdlets don't accept; they now fail instead when an installed version came from a source other than the requested one.

- _agent_: verify updater and tunnel enrollment TLS certificates with Windows ([#2132](https://github.com/Devolutions/devolutions-gateway/issues/2132)) ([3718c8aa8b](https://github.com/Devolutions/devolutions-gateway/commit/3718c8aa8bef2bf8f5d2f01e1ccdb3572e621270)) ([#2263](https://github.com/Devolutions/devolutions-gateway/issues/2263)) ([378f474e4f](https://github.com/Devolutions/devolutions-gateway/commit/378f474e4f8d68dbeb3b8c9bef50e161482c5128)) ([ARC-513](https://devolutions.atlassian.net/browse/ARC-513)) ([DGW-554](https://devolutions.atlassian.net/browse/DGW-554))

  The updater and tunnel enrollment could fail with `UnknownIssuer` when the issuing root CA wasn't yet in the local store.
  Windows now verifies their certificates, fetching missing roots and honoring enterprise trust policies, while `SSL_CERT_FILE` and `SSL_CERT_DIR` still replace the trusted roots when set.

- _agent,jetsocat_: fix a named pipe use-after-free and a process lookup loop ([#2268](https://github.com/Devolutions/devolutions-gateway/issues/2268)) ([7686ac5775](https://github.com/Devolutions/devolutions-gateway/commit/7686ac57750722a1f4b1ba3d64b4794699e95df0)) ([#2270](https://github.com/Devolutions/devolutions-gateway/issues/2270)) ([617f377d49](https://github.com/Devolutions/devolutions-gateway/commit/617f377d49522719d54650a08f8c60e4910a5061)) ([DGW-531](https://devolutions.atlassian.net/browse/DGW-531)) ([DGW-534](https://devolutions.atlassian.net/browse/DGW-534))

  mio 1.2.4 fixes a Windows named pipe use-after-free that could crash the Agent or Jetsocat, and the Agent's process image path lookup no longer retries forever on failure.

- _agent_: skip stale MSI product codes when detecting installed products ([#2228](https://github.com/Devolutions/devolutions-gateway/issues/2228)) ([938b80d451](https://github.com/Devolutions/devolutions-gateway/commit/938b80d45137377be4ce645efd3c67090e70793c)) ([DGW-556](https://devolutions.atlassian.net/browse/DGW-556))

  An orphaned MSI entry, for example from an interrupted uninstall, no longer makes jump sessions report Remote Desktop Manager as not installed.

- _jetsocat_: keep the WebSocket keep-alive task alive ([#2232](https://github.com/Devolutions/devolutions-gateway/issues/2232)) ([ae1d10d162](https://github.com/Devolutions/devolutions-gateway/commit/ae1d10d162b41e5b9367ed63a745e240bed58447)) ([RDMW-25803](https://devolutions.atlassian.net/browse/RDMW-25803))

  Jetsocat now sends a keep-alive ping every 45 seconds on idle WebSocket tunnels.

### Build

- _webapp_: update LDAP WASM to 0.3.5 ([#2133](https://github.com/Devolutions/devolutions-gateway/issues/2133)) ([f65c1ab2b3](https://github.com/Devolutions/devolutions-gateway/commit/f65c1ab2b33a9cfb2561dee58cf6c0c65f10c37e))

## 2026.3.3 (2026-10-14)

### Features

- _dgw_: keep agent tunnel data in a shared gateway.db ([#2039](https://github.com/Devolutions/devolutions-gateway/issues/2039)) ([e8ac5ef235](https://github.com/Devolutions/devolutions-gateway/commit/e8ac5ef235cea5f748043ae49baf636cd4bd2e62)) ([DGW-464](https://devolutions.atlassian.net/browse/DGW-464))

  Agent Tunnel data moves from `agent_tunnel.db` to `gateway.db` in the Gateway data directory.
  Gateway creates `gateway.db` on every start, even when Agent Tunnel is disabled.
  On the first start after upgrading, Gateway imports and removes an existing `agent_tunnel.db`, so enrolled agents keep working without enrolling again.
  Downgrading afterwards means agents have to enroll again, because earlier versions only read `agent_tunnel.db`.

- _dgw_: honor an explicit agent on KDC tokens ([#2068](https://github.com/Devolutions/devolutions-gateway/issues/2068)) ([458a0db6e4](https://github.com/Devolutions/devolutions-gateway/commit/458a0db6e4b8ac945ce75d3176089aa30846208b)) ([DGW-453](https://devolutions.atlassian.net/browse/DGW-453))

  KDC tokens can name an explicit agent with `jet_agent_id`, as association and JMUX tokens already do.
  `/jet/KdcProxy` then sends every Kerberos message through that agent or fails, without falling back to a direct connection or another agent; tokens without the claim keep working as before.
  Previously, the client's Kerberos traffic for an RDP session pinned to an agent could reach the KDC directly from Gateway or through a different agent.
  Through an agent, the KDC must use `tcp://`: a `udp://` KDC with an explicit agent is rejected.

### Bug Fixes

- _dgw,agent_: fix Windows service crash at startup ([#2069](https://github.com/Devolutions/devolutions-gateway/issues/2069)) ([20c0119493](https://github.com/Devolutions/devolutions-gateway/commit/20c011949311b87c3422656e4472291b409ee9a1)) ([DGW-460](https://devolutions.atlassian.net/browse/DGW-460))

  The Gateway Windows service could crash at startup with an access violation in `ntdll.dll` and never start, as seen after updating to 2026.3.2 on Windows Server 2016.
  The Agent Windows service could crash the same way and is fixed too.
  When the service fails to start, for example because of an invalid configuration, Gateway and Agent now exit with a nonzero status, so service managers such as systemd can detect the failure and restart them.

## 2026.3.2 (2026-10-09)

### Bug Fixes

- _dgw_: start shadow viewers at the live picture ([#2061](https://github.com/Devolutions/devolutions-gateway/issues/2061)) ([3f41378f0b](https://github.com/Devolutions/devolutions-gateway/commit/3f41378f0bcc015d8f099b0cb60f624a8e94ba80)) ([DGW-457](https://devolutions.atlassian.net/browse/DGW-457))

  A viewer joining a live recording got every frame since the source's last key frame and started playing from there, so it began behind the live edge, by the whole session when the source sends only one key frame.
  Gateway now only decodes those frames and sends the current picture as the first key frame, like before the session streaming rework.

- _agent-installer_: label the package broker as UniGetUI Package Broker ([#2057](https://github.com/Devolutions/devolutions-gateway/issues/2057)) ([72233dfd03](https://github.com/Devolutions/devolutions-gateway/commit/72233dfd03a4223f207c52edc187bf1f5561fe38)) ([#2064](https://github.com/Devolutions/devolutions-gateway/issues/2064)) ([e1dca6a6e9](https://github.com/Devolutions/devolutions-gateway/commit/e1dca6a6e9b406cc4f604310a9944c4c696fec23))

  The Agent installer now names the Package Broker feature after the client it serves: "UniGetUI Package Broker" in English, "Service d'installation de paquets UniGetUI" in French and "UniGetUI-paketmäklare" in Swedish.

## 2026.3.1 (2026-10-09)

### Security

- _agent_: use TLS for PowerShell Universal gRPC over HTTPS ([#2017](https://github.com/Devolutions/devolutions-gateway/issues/2017)) ([d0f13ef9ff](https://github.com/Devolutions/devolutions-gateway/commit/d0f13ef9ff967d3cd8bfdb5ddee56d25eb783e5f)) ([PSU-1420](https://devolutions.atlassian.net/browse/PSU-1420))

  Previously, a PowerShell Universal Agent configured with an `https://` `ServerUrl` connected without TLS, so its AppToken could have been sent unencrypted.
  The connection now uses TLS with the system's trusted root certificates, and plain `http://` URLs keep working.
  If you configured an HTTPS `ServerUrl` on 2026.3.0 or earlier, rotate the AppToken.

### Features

- _agent,agent-installer_: make the package broker available ([#1975](https://github.com/Devolutions/devolutions-gateway/issues/1975)) ([504e9908ba](https://github.com/Devolutions/devolutions-gateway/commit/504e9908baab79b3d9616861b806257baaf916af)) ([#1977](https://github.com/Devolutions/devolutions-gateway/issues/1977)) ([a9e1555a66](https://github.com/Devolutions/devolutions-gateway/commit/a9e1555a66c1da9a7edfaac356a9032fd426fc79)) ([#1978](https://github.com/Devolutions/devolutions-gateway/issues/1978)) ([16658918bb](https://github.com/Devolutions/devolutions-gateway/commit/16658918bba6dbbd24018755f5e8fed539433aab)) ([#1980](https://github.com/Devolutions/devolutions-gateway/issues/1980)) ([e9934c2aee](https://github.com/Devolutions/devolutions-gateway/commit/e9934c2aee42cddaeb96c8a85aee9f2190e76719)) ([#2020](https://github.com/Devolutions/devolutions-gateway/issues/2020)) ([f52641f2e3](https://github.com/Devolutions/devolutions-gateway/commit/f52641f2e3885344592948ef67ae729de5371564)) ([#2023](https://github.com/Devolutions/devolutions-gateway/issues/2023)) ([b0b5d86b7c](https://github.com/Devolutions/devolutions-gateway/commit/b0b5d86b7c39fb60dd5ac084b4c42ee30e57f93b)) ([#2024](https://github.com/Devolutions/devolutions-gateway/issues/2024)) ([45a51c2137](https://github.com/Devolutions/devolutions-gateway/commit/45a51c21372decc07e86effe3b6f04609f30ee70)) ([#2025](https://github.com/Devolutions/devolutions-gateway/issues/2025)) ([5fcfa7fc64](https://github.com/Devolutions/devolutions-gateway/commit/5fcfa7fc6444a39e49aabcd3d77d1a2b9e9a836b)) ([#2037](https://github.com/Devolutions/devolutions-gateway/issues/2037)) ([446842aabc](https://github.com/Devolutions/devolutions-gateway/commit/446842aabc0f2f82b5de24dd892c0bb5d40e08a1))

  The package broker runs package manager operations requested by Windows users, as allowed by an administrator-managed JSON package policy.
  Enable it with the Package Broker feature of the Agent installer, which is off by default; for unattended installs, add `F.PackageBroker` to `ADDLOCAL`.
  The installer doesn't deploy a policy: the broker rejects package requests until one is deployed, by default in `%ProgramData%\Devolutions\PackageBroker\`.
  Administrators can validate and manage the policy through the broker API, and policy changes and rejected change attempts are logged to the Windows Event Log.
  Deny rules match whenever a request might fall within them, while Allow rules require a definite match.
  The broker verifies the calling process and its signature, resolves package manager executables as the requesting user, and validates package ids, versions, source names and install locations before running a package manager.

- _agent_: clarify RDP Extension description ([#1998](https://github.com/Devolutions/devolutions-gateway/issues/1998)) ([722227d326](https://github.com/Devolutions/devolutions-gateway/commit/722227d326a2ff7b98df692e082d7cde3af3f32d))

  The Agent installer describes the RDP Extension as enabling RDP session features such as remote execution, jump sessions and remote logoff.

- _agent_: remove experimental label from PowerShell Universal Agent ([#2016](https://github.com/Devolutions/devolutions-gateway/issues/2016)) ([3a3714e0a4](https://github.com/Devolutions/devolutions-gateway/commit/3a3714e0a486730c5cf020f523c393a50a8ec325))

  The Agent installer no longer marks the PowerShell Universal Agent feature as experimental.

- _installer_: support custom service accounts ([2f382935c2](https://github.com/Devolutions/devolutions-gateway/commit/2f382935c28632ca64e64cfbd5f528af34b0ec0d))

  Choose a custom service account when installing Devolutions Gateway, and keep the existing identity during upgrades.
  Regular users, managed service accounts and the Gateway virtual account are supported.
  Regular user accounts require their password again on each major upgrade.

- _agent_: support custom Gateway service accounts ([c5dd1e9e57](https://github.com/Devolutions/devolutions-gateway/commit/c5dd1e9e57250e197fbe0ff8bd8bac2c09a05e60))

  Gateway updates follow the selected Gateway service account.
  Unattended updates are limited to passwordless accounts, and the Agent reports when an update requires credentials supplied manually.

- _dgw,installer_: configure service accounts from PowerShell ([1d09b259b3](https://github.com/Devolutions/devolutions-gateway/commit/1d09b259b3a3506f96b646d54e29e19e80487c3e))

  Install or upgrade Gateway on Windows under a chosen service account from PowerShell.
  Failed installations now report the MSI error and keep diagnostic logs.
  Password-based accounts require credentials again for major upgrades, and the password is visible to privileged users who can inspect process command lines.

- _agent,agent-installer_: refresh Agent branding ([#2018](https://github.com/Devolutions/devolutions-gateway/issues/2018)) ([86df61e965](https://github.com/Devolutions/devolutions-gateway/commit/86df61e96524917ff64bfc925ac4098c0b6f6327))

  The service, shell extension, Desktop Agent tray and installer use the new Agent icon and images.

- _dgw_: list Gateway-generated artifacts in the recording manifest ([#2003](https://github.com/Devolutions/devolutions-gateway/issues/2003)) ([4e18d9c1a7](https://github.com/Devolutions/devolutions-gateway/commit/4e18d9c1a77eb9acac41699d8345d754229819ee))

  The recording manifest format supports an `artifacts` object next to `files` for Gateway-generated, non-playable files such as a future AI analysis.
  Gateway doesn't generate any artifacts yet; `artifacts` is omitted when empty, so manifests are unchanged.

- _dgw_: honor an explicit agent on JMUX tokens ([#2021](https://github.com/Devolutions/devolutions-gateway/issues/2021)) ([20e5861680](https://github.com/Devolutions/devolutions-gateway/commit/20e58616801672546fea6786256dc351e4a88312)) ([DGW-451](https://devolutions.atlassian.net/browse/DGW-451))

  JMUX tokens can name an explicit agent with `jet_agent_id`, as association tokens already do.
  Every JMUX channel of the session then goes through that agent or fails with `OPEN_FAILURE`, without falling back to a direct connection or route matching.
  If Agent Tunnel is disabled, the session is rejected up front; tokens without the claim keep working as before.
  The .NET `JmuxClaims` and tokengen support the optional claim.

- _agent,agent-installer_: add Swedish localization ([#2031](https://github.com/Devolutions/devolutions-gateway/issues/2031)) ([f13a9a1615](https://github.com/Devolutions/devolutions-gateway/commit/f13a9a161541f2b4249766dac588dc51b2727233))

  Devolutions Agent now installs in Swedish on systems using a Swedish UI language, and the Desktop Agent tray menu and messages are translated.
  Swedish was contributed by Daniel Nylander.

- _dgw_: stream reconnecting WebM sessions ([#1942](https://github.com/Devolutions/devolutions-gateway/issues/1942)) ([81a3141c5e](https://github.com/Devolutions/devolutions-gateway/commit/81a3141c5ecf296100cb9f4e47c10706bf9b116a)) ([RDMW-24281](https://devolutions.atlassian.net/browse/RDMW-24281))

  Live shadowing of a WebM recording keeps playing when the recorded session reconnects or changes size: Gateway re-encodes the clips into fixed-size segments and streams them over one WebSocket.
  Players opt in with the `jrec-shadow.v2` WebSocket subprotocol and get a `SegmentStarted` message before each new segment; other players' streams end cleanly at the first reconnect or resize instead of freezing.
  Viewers get `StreamEnded` when the recorded session disconnects and can't reconnect, and requests that can't be streamed are closed with 4001, 4002 or 4003 instead of failing the upgrade.

- _webapp_: play session-protocol WebM streams ([#1943](https://github.com/Devolutions/devolutions-gateway/issues/1943)) ([62de985e3e](https://github.com/Devolutions/devolutions-gateway/commit/62de985e3ef9dfc7077ea738ec693503d80388e1)) ([RDMW-24281](https://devolutions.atlassian.net/browse/RDMW-24281))

  The shadow player keeps playing live recordings that reconnect or change size, with its own controls and one timeline across segments.
  Against an older Gateway, it reconnects without `jrec-shadow.v2` and plays the single segment that Gateway sends.

### Bug Fixes

- _agent_: start the session process only for remote sessions ([#1995](https://github.com/Devolutions/devolutions-gateway/issues/1995)) ([13919492a0](https://github.com/Devolutions/devolutions-gateway/commit/13919492a0c66b4282823b2ad4a9e7e9f2f43247))

  The Devolutions Session process is no longer started in console sessions, where it can't serve the RDP dynamic virtual channel and exited with an error.

- _dgw_: identify subscriber requests ([#1996](https://github.com/Devolutions/devolutions-gateway/issues/1996)) ([ad4d129051](https://github.com/Devolutions/devolutions-gateway/commit/ad4d129051984a9870f1dadb2f382164b713d35d))

  Every subscriber notification carries a versioned Devolutions Gateway `User-Agent` header so endpoints can identify the caller.

- _installer_: respect certificate store context ([912fd9a889](https://github.com/Devolutions/devolutions-gateway/commit/912fd9a889208435b67a7bf5abcdcd5da3cdafb6))

  Certificate warnings are resolved against the existing or selected service account.
  Manually managed user or service certificate stores are kept only when the service account is unchanged, and named machine stores are supported.

- _agent_: report product update failures alongside an Agent self-update ([28da053f73](https://github.com/Devolutions/devolutions-gateway/commit/28da053f730321537c05d47ec033fb5265acba88))

  Product update failures are now published even when an Agent self-update in the same run succeeds.

- _agent_: improve PowerShell Universal Agent connection resilience ([#2022](https://github.com/Devolutions/devolutions-gateway/issues/2022)) ([7b512121bc](https://github.com/Devolutions/devolutions-gateway/commit/7b512121bc6c4d093a77ee13ee520bc13532a05c))

  The PowerShell Universal Agent now recovers on its own from conditions that previously required a service restart.
  A `$secret:` AppToken is resolved on every connection attempt with a 30-second limit, silently dropped connections are detected with TCP and HTTP/2 keepalives, and connection attempts are bounded by timeouts.
  A job that stops reading its input no longer stalls other jobs, stop requests or service shutdown; memory is bounded to 64 MiB per job and 256 MiB for all jobs.
  `ServerUrl` must now use the `http` or `https` scheme: other schemes such as `grpcs` previously connected in plaintext and are now rejected at startup.
  The AppToken, and any credentials or query parameters in `ServerUrl`, are no longer written to logs.

- _agent_: harden PowerShell Universal Agent job supervision ([#2030](https://github.com/Devolutions/devolutions-gateway/issues/2030)) ([abe40edfc1](https://github.com/Devolutions/devolutions-gateway/commit/abe40edfc118964a7d31ed40e73b26433cee87c4))

  A job whose stdin input makes no progress for 5 minutes is now stopped, reported as "no stdin consumed for 300s while input was unread", even when its backlog is below the 16 MiB stall threshold.
  A `$secret:` AppToken lookup completes when the PowerShell worker exits, even if a vault helper keeps its output open.
  Stop requests apply while the process start notification is held back, failed resumes are reported as start failures, and gracefully stopped jobs are reported as canceled.

- _agent_: make PowerShell Universal Agent stdin limits and job start more reliable ([#2032](https://github.com/Devolutions/devolutions-gateway/issues/2032)) ([b4ad554637](https://github.com/Devolutions/devolutions-gateway/commit/b4ad5546377ecaa1fb3d0cd3b2c0bc40bdb3eb88))

  Jobs stopped for exceeding a stdin limit can no longer make the Agent buffer more than 64 MiB beyond the per-connection stdin budget.
  Stalled jobs are stopped only when that frees enough budget for the incoming input; otherwise, only the job receiving it fails.
  On Windows, a job no longer fails to start when a thread injected into its process, for example by security software, exits before the Agent resumes the process.

- _webapp_: honor the RDP port in the host field ([#2038](https://github.com/Devolutions/devolutions-gateway/issues/2038)) ([92b746928e](https://github.com/Devolutions/devolutions-gateway/commit/92b746928e6e354b7cc9b3f25fca9a33ba5dcb35))

  RDP sessions started from the standalone web client now use a non-default port entered as `host:port`, as the SSH, VNC and ARD clients already did, instead of always connecting to 3389.

## 2026.3.0 (2026-09-15)

### Security

- _agent_: harden package broker file and executable validation ([#1869](https://github.com/Devolutions/devolutions-gateway/issues/1869)) ([5b0844d816](https://github.com/Devolutions/devolutions-gateway/commit/5b0844d8160d23878d3c18ba5d2a07c32d716708)) ([DGW-419](https://devolutions.atlassian.net/browse/DGW-419)) ([#1870](https://github.com/Devolutions/devolutions-gateway/issues/1870)) ([d1bcc02e80](https://github.com/Devolutions/devolutions-gateway/commit/d1bcc02e80a50a76b3c174129597c7f4842f9f0a)) ([#1872](https://github.com/Devolutions/devolutions-gateway/issues/1872)) ([27f7fc9377](https://github.com/Devolutions/devolutions-gateway/commit/27f7fc9377e939bd2f109246909d506169acff8a)) ([#1889](https://github.com/Devolutions/devolutions-gateway/issues/1889)) ([4e10a490f6](https://github.com/Devolutions/devolutions-gateway/commit/4e10a490f6a365160d364b32827c9d5a838d33d5)) ([#1906](https://github.com/Devolutions/devolutions-gateway/issues/1906)) ([88799db384](https://github.com/Devolutions/devolutions-gateway/commit/88799db384c41dbfae4d6eb92bfc86da53db1cd5))

  The Agent now validates package policy files, broker executables, signatures, ownership, and permissions before trusting them for elevated operations.

- _agent_: harden package broker client and execution isolation ([#1871](https://github.com/Devolutions/devolutions-gateway/issues/1871)) ([48f9b0c4b7](https://github.com/Devolutions/devolutions-gateway/commit/48f9b0c4b768ea72a9f561dba7b7988ddbc79dd9)) ([#1873](https://github.com/Devolutions/devolutions-gateway/issues/1873)) ([0e2f9a485c](https://github.com/Devolutions/devolutions-gateway/commit/0e2f9a485c9670bdd750a921607f3cebc487ffc9)) ([#1892](https://github.com/Devolutions/devolutions-gateway/issues/1892)) ([1fe893d2b1](https://github.com/Devolutions/devolutions-gateway/commit/1fe893d2b16211d4f62cf308a7f2f5c0f5b09613)) ([#1902](https://github.com/Devolutions/devolutions-gateway/issues/1902)) ([23a97845f8](https://github.com/Devolutions/devolutions-gateway/commit/23a97845f847664f675227bb0fd39ae33a7476ec)) ([#1903](https://github.com/Devolutions/devolutions-gateway/issues/1903)) ([4c4cd8792f](https://github.com/Devolutions/devolutions-gateway/commit/4c4cd8792f87e663ba3c11bd61af305bbdaca050))

  The Agent now verifies the requesting Windows user, restricts temporary scripts and operation hooks, and protects the broker from connection floods.

- _agent_: restrict Agent Tunnel private key permissions on Windows ([#1931](https://github.com/Devolutions/devolutions-gateway/issues/1931)) ([f87b5d7a74](https://github.com/Devolutions/devolutions-gateway/commit/f87b5d7a746cd618f1ce66ed34284e163921193c))

  New Agent Tunnel private keys are accessible only to SYSTEM and Administrators.

### Features

- _agent_: add Chocolatey, Scoop, vcpkg, .NET, pip, Cargo, npm, and Bun package broker support ([#1874](https://github.com/Devolutions/devolutions-gateway/issues/1874)) ([8e66d24fe9](https://github.com/Devolutions/devolutions-gateway/commit/8e66d24fe99935410e6fd7c21892fab4f7f25e37)) ([#1876](https://github.com/Devolutions/devolutions-gateway/issues/1876)) ([5e480c9804](https://github.com/Devolutions/devolutions-gateway/commit/5e480c98045c4a85d1e2523c49d1ce522c73a5a3)) ([#1881](https://github.com/Devolutions/devolutions-gateway/issues/1881)) ([235e3a29b5](https://github.com/Devolutions/devolutions-gateway/commit/235e3a29b53adcba54d2e169591bd5c0f179b37f)) ([#1880](https://github.com/Devolutions/devolutions-gateway/issues/1880)) ([d1c276bc57](https://github.com/Devolutions/devolutions-gateway/commit/d1c276bc57417026330bf48f05a07d6341ed6657)) ([#1878](https://github.com/Devolutions/devolutions-gateway/issues/1878)) ([911a658eed](https://github.com/Devolutions/devolutions-gateway/commit/911a658eed79759e0abaec574d0865fbbc5127fd)) ([#1877](https://github.com/Devolutions/devolutions-gateway/issues/1877)) ([3881db378e](https://github.com/Devolutions/devolutions-gateway/commit/3881db378e1440e203294856cdfb6af59d609d14)) ([#1882](https://github.com/Devolutions/devolutions-gateway/issues/1882)) ([f348786471](https://github.com/Devolutions/devolutions-gateway/commit/f348786471e65bed816cfc96952ab587c96b8bc2)) ([#1879](https://github.com/Devolutions/devolutions-gateway/issues/1879)) ([771cd11aae](https://github.com/Devolutions/devolutions-gateway/commit/771cd11aae97bd039e174ee5d729039637765ea6))

- _agent_: bundle multi-pwsh with the Windows installer ([#1904](https://github.com/Devolutions/devolutions-gateway/issues/1904)) ([d204d8e42b](https://github.com/Devolutions/devolutions-gateway/commit/d204d8e42bb6d76ae537e04a70ea6f879f79abc8))

  The Agent installer now includes the multi-pwsh executable required for PowerShell Universal integration.

- _agent_: publish a multi-architecture Docker container ([#1912](https://github.com/Devolutions/devolutions-gateway/issues/1912)) ([ec6951bcfb](https://github.com/Devolutions/devolutions-gateway/commit/ec6951bcfb75ca922475bbcd0f45b93f1c0759cb))

  The Agent container enables PowerShell Universal by default and includes multi-pwsh support.

- _agent_: support package operation cancellation ([#1913](https://github.com/Devolutions/devolutions-gateway/issues/1913)) ([db23a516eb](https://github.com/Devolutions/devolutions-gateway/commit/db23a516ebcb11cc0e7740df577c974f9631d9b7)) ([DGW-437](https://devolutions.atlassian.net/browse/DGW-437))

  Clients can cancel package operations through an asynchronous, idempotent endpoint.

- _agent_: stream package operation output and status updates ([#1914](https://github.com/Devolutions/devolutions-gateway/issues/1914)) ([f413772c4f](https://github.com/Devolutions/devolutions-gateway/commit/f413772c4f379c3b22f4c1a3fc64eb48cf162880)) ([DGW-438](https://devolutions.atlassian.net/browse/DGW-438))

  Clients receive live standard output, standard error, and status notifications through a dedicated channel for each operation.

- _agent_: [**breaking**] expose the active package policy ([#1937](https://github.com/Devolutions/devolutions-gateway/issues/1937)) ([ab34966851](https://github.com/Devolutions/devolutions-gateway/commit/ab3496685169d13528e578aad820f6b8ef35ec0b))

  Authenticated clients can retrieve the validated active package policy through `GET /v1/policy`.
  Package policy files must now use JSON; YAML policy files are rejected.

- _dgw_: download multi-clip recordings as ZIP archives ([#1923](https://github.com/Devolutions/devolutions-gateway/issues/1923)) ([e34e0a4b05](https://github.com/Devolutions/devolutions-gateway/commit/e34e0a4b055ad2e12fd671f4845ea66a62ef476d))

  `GET /jet/jrec/pull/{id}` streams `recording.json` and every clip in the session manifest as one archive.

- _dgw_: support VMConnect through RDCleanPath ([#1372](https://github.com/Devolutions/devolutions-gateway/issues/1372)) ([1c06391a0c](https://github.com/Devolutions/devolutions-gateway/commit/1c06391a0ce6a673861cc7776e97a97731fa99f2)) ([Devolutions/IronRDP#1505](https://github.com/Devolutions/IronRDP/pull/1505))

- _dgw_: enable target-side Kerberos credential injection without debug flags ([#1895](https://github.com/Devolutions/devolutions-gateway/issues/1895)) ([0e91bbf503](https://github.com/Devolutions/devolutions-gateway/commit/0e91bbf503ed7e49a6824c45615fda45688fb4d1)) ([#1953](https://github.com/Devolutions/devolutions-gateway/issues/1953)) ([f0828c91c2](https://github.com/Devolutions/devolutions-gateway/commit/f0828c91c2b3f7bd0094013536fbdc94c38339bb)) ([DVLS-14697](https://devolutions.atlassian.net/browse/DVLS-14697))

  Existing debug configuration keys still parse so deployments can upgrade without configuration errors.

- _dgw_: stabilize Agent Tunnel and persist authorization ([#1958](https://github.com/Devolutions/devolutions-gateway/issues/1958)) ([0086a50237](https://github.com/Devolutions/devolutions-gateway/commit/0086a50237e2809bb091fa19fe491527f8724d19)) ([#1947](https://github.com/Devolutions/devolutions-gateway/issues/1947)) ([16a9cf7da4](https://github.com/Devolutions/devolutions-gateway/commit/16a9cf7da4a31394c72971ce0f61c3b76e3cfe0e))

  Agent Tunnel is now a stable, opt-in feature.
  Accepted Agent identities and authorized keys persist across Gateway restarts; Agents enrolled before stabilization must be enrolled again.

- _installer_: configure Agent Tunnel during setup ([#1969](https://github.com/Devolutions/devolutions-gateway/issues/1969)) ([1b709918fe](https://github.com/Devolutions/devolutions-gateway/commit/1b709918fe38de7d4d6ea1d88beb3cf2446f7ae0))

  Administrators can enable Agent Tunnel and change its default UDP listening port of 4433.

- _webapp_: add ARD input-only encryption ([#1965](https://github.com/Devolutions/devolutions-gateway/issues/1965)) ([1eb4d47625](https://github.com/Devolutions/devolutions-gateway/commit/1eb4d476253648db155d8c7f312d869f1bad5ca5))

- _dgw,agent_: route JMUX channels through connected agents ([#1974](https://github.com/Devolutions/devolutions-gateway/issues/1974)) ([fde0daff75](https://github.com/Devolutions/devolutions-gateway/commit/fde0daff7566f6d34afd38cf4604f07d776e938a))

  Matching Agent Tunnel routes carry JMUX channels without falling back to direct TCP when the selected Agent route fails.

### Bug Fixes

- _agent_: report and establish PowerShell DVC availability reliably ([#1867](https://github.com/Devolutions/devolutions-gateway/issues/1867)) ([27ffa7906e](https://github.com/Devolutions/devolutions-gateway/commit/27ffa7906e27aa6d4e0bd8775034c44b87961628)) ([4528d093e8](https://github.com/Devolutions/devolutions-gateway/commit/4528d093e8775fc190d517037277a2c882602912))

  The Agent no longer advertises unavailable PowerShell execution, and transient DVC opens can retry until the negotiation deadline.

- _dgw,agent_: make Agent Tunnel DNS route matching explicit ([#1884](https://github.com/Devolutions/devolutions-gateway/issues/1884)) ([29ec5ea5a2](https://github.com/Devolutions/devolutions-gateway/commit/29ec5ea5a2047f6b56d7d5a2a33ddb25a7e0174b)) ([#1886](https://github.com/Devolutions/devolutions-gateway/issues/1886)) ([0ec200ad5d](https://github.com/Devolutions/devolutions-gateway/commit/0ec200ad5d383fd648e741e0a303c7ed60405810))

  Plain domains match only themselves, while wildcard domains match subdomains; mixed old and new routing semantics now fail clearly.

- _dgw_: keep both credential-injection CredSSP legs on the same protocol ([#1862](https://github.com/Devolutions/devolutions-gateway/issues/1862)) ([6ccf248c58](https://github.com/Devolutions/devolutions-gateway/commit/6ccf248c58cc5bf71a33a8e6b070648b7c65a1f5)) ([DVLS-14697](https://devolutions.atlassian.net/browse/DVLS-14697))

  Both connections now use one Kerberos-or-NTLM decision, preventing handshake failures when their authentication protocols disagree.

- _dgw_: request credential-injection Kerberos tickets for the Gateway hostname ([#1856](https://github.com/Devolutions/devolutions-gateway/issues/1856)) ([8e5dc9142b](https://github.com/Devolutions/devolutions-gateway/commit/8e5dc9142b80035c366264ada68f0bad5061c947))

- _agent_: report only available package managers as capabilities ([#1901](https://github.com/Devolutions/devolutions-gateway/issues/1901)) ([d71feadfca](https://github.com/Devolutions/devolutions-gateway/commit/d71feadfca74d2285511fcb3bfc6d799f6d2754a))

- _agent_: support app execution aliases for elevated package operations ([#1907](https://github.com/Devolutions/devolutions-gateway/issues/1907)) ([d45b176d89](https://github.com/Devolutions/devolutions-gateway/commit/d45b176d8966917deead2e71cfc389bbc396fd71))

- _webapp_: recover shadow playback after recording gaps ([#1916](https://github.com/Devolutions/devolutions-gateway/issues/1916)) ([ed74e60bb1](https://github.com/Devolutions/devolutions-gateway/commit/ed74e60bb170f28daa33411f27420ccb62f74a9f))

  Playback resumes from the latest available video when screen updates continue after a recording gap.

- _webapp_: restore hostname suggestion contrast ([#1929](https://github.com/Devolutions/devolutions-gateway/issues/1929)) ([1dd9b44f99](https://github.com/Devolutions/devolutions-gateway/commit/1dd9b44f99fabba24928361b890162ceb2d62368)) ([DGW-337](https://devolutions.atlassian.net/browse/DGW-337))

  Hostname suggestions remain readable in light and dark themes.

- _dgw_: reuse credential injection across reconnects ([#1900](https://github.com/Devolutions/devolutions-gateway/issues/1900)) ([316a53c5fe](https://github.com/Devolutions/devolutions-gateway/commit/316a53c5fed89d0a28235440c4f2dd21259bc104)) ([DVLS-14697](https://devolutions.atlassian.net/browse/DVLS-14697))

  Native RDP reconnects can reuse provisioned credentials for the association token lifetime.

- _webapp_: fix the VNC form in non-secure browser contexts ([#1964](https://github.com/Devolutions/devolutions-gateway/issues/1964)) ([bd620363c2](https://github.com/Devolutions/devolutions-gateway/commit/bd620363c2a0eac781826f5e080b314de4c18e8b))

- _dgw,jetsocat_: flush JMUX messages promptly ([#1939](https://github.com/Devolutions/devolutions-gateway/pull/1939)) ([8ff9e59942](https://github.com/Devolutions/devolutions-gateway/commit/8ff9e599426684cced588253dfb9dc900cafef44))

  Round-trip-dependent traffic such as HTTP/2 uploads no longer accumulates the JMUX flush delay on every flow-control update.

## 2026.2.4 (2026-07-24)

### Features

- _agent_: add PSU agent functionality ([#1840](https://github.com/Devolutions/devolutions-gateway/issues/1840)) ([182abc28c4](https://github.com/Devolutions/devolutions-gateway/commit/182abc28c4c3e9f6fcc942b393f4c246fa148d44)) ([#1848](https://github.com/Devolutions/devolutions-gateway/issues/1848)) ([a9a2bb508e](https://github.com/Devolutions/devolutions-gateway/commit/a9a2bb508e79d0c45447ed98ca20067fcf883faa)) ([#1851](https://github.com/Devolutions/devolutions-gateway/issues/1851)) ([e962198fad](https://github.com/Devolutions/devolutions-gateway/commit/e962198fad781ecda6c1e09a598a268f82fb6de6))

  Adding ability to Devolutions Agent to connect to PSU over gRPC and
  start child processes to run PSRP requests from PSU.

- _webapp_: align standalone UI with DVLS theme ([#1845](https://github.com/Devolutions/devolutions-gateway/issues/1845)) ([db5866b8a8](https://github.com/Devolutions/devolutions-gateway/commit/db5866b8a841a3704d509fa2f2ef5b4b91a98f4d))

  Aligns the standalone Gateway webapp styling with the DVLS theme, adding
  light and dark theme support and refreshing the main UI surfaces users
  interact with.

  This updates the sidebar, login page, session backgrounds, dropdowns,
  reconnect form layout, and toast spacing so the standalone Gateway
  webapp feels consistent with the DVLS experience.

- _webapp_: add Active Directory web client ([#1849](https://github.com/Devolutions/devolutions-gateway/issues/1849)) ([264932d8ce](https://github.com/Devolutions/devolutions-gateway/commit/264932d8ce778fad04986ee1e5f3d7972114200d))

  Adds Active Directory support to the standalone Gateway web client,
  allowing users to open LDAP and LDAPS sessions from the Gateway UI.

  The new experience includes an Active Directory connection form, session
  tab handling, LDAP-backed data operations, and theme-aligned Active
  Directory UI integration using the published Active Directory web
  component package.

- _dgw_: add Session Recording Log artifacts ([#1857](https://github.com/Devolutions/devolutions-gateway/issues/1857)) ([e84baaa94b](https://github.com/Devolutions/devolutions-gateway/commit/e84baaa94b418af976f5742ef0201455161652a2)) ([DGW-403](https://devolutions.atlassian.net/browse/DGW-403))

  Adds server-side support for Session Recording Log recording artifacts.

  Gateway can now accept JREC recording pushes with `fileType=slog`,
  persist the raw UTF-8 NDJSON stream as `.slog`, and serve `.slog`
  downloads with the `application/x-ndjson` content type. This establishes
  the Gateway storage contract needed by AD Session Recording Log
  producers and future viewers.

- _agent_: implement package broker ([#1847](https://github.com/Devolutions/devolutions-gateway/issues/1847)) ([66c8377d40](https://github.com/Devolutions/devolutions-gateway/commit/66c8377d4038236424d32224eb88e6cf6c275e96))

  Introduces a package broker in Devolutions Agent that enables
  policy-driven software installation and management. It supports winget
  and PowerShell package managers, JSON and YAML policy definitions with
  evaluation and schema generation, elevated and non-elevated execution
  with user impersonation, and pipe-based authentication that validates
  the effective user and calling executable signature.

### Bug Fixes

- _dgw_: write boot.stacktrace file when running as a service ([#1838](https://github.com/Devolutions/devolutions-gateway/issues/1838)) ([48a8512bf6](https://github.com/Devolutions/devolutions-gateway/commit/48a8512bf656352a6c57958606480daa0f070629)) ([DGW-401](https://devolutions.atlassian.net/browse/DGW-401))

- _session_: scope RDM jump host discovery to the current Windows session ([#1839](https://github.com/Devolutions/devolutions-gateway/issues/1839)) ([3c9fbf65c0](https://github.com/Devolutions/devolutions-gateway/commit/3c9fbf65c0492d1fd02a488b893dc67c6957fe5b))

  Fixes RDM (Remote Desktop Manager) “jump host” discovery to only consider RDM instances running in the current Windows session, preventing cross-session collisions when the same user has multiple concurrent sessions.

- _agent-installer_: fail the install if the agent tunnel can't reach the gateway ([#1837](https://github.com/Devolutions/devolutions-gateway/issues/1837)) ([559f4c2ba3](https://github.com/Devolutions/devolutions-gateway/commit/559f4c2ba30b87afd093ab7136dff8167f231887))

- _agent_: recover DVC initialization after session readiness ([#1852](https://github.com/Devolutions/devolutions-gateway/issues/1852)) ([b897c59b7c](https://github.com/Devolutions/devolutions-gateway/commit/b897c59b7cbd3f1ea4bd3fa9fae7204c99f1f79f))

  Improves Devolutions Agent reliability for RDP connections that use
  multi-step authentication or reconnect an existing session. The session
  host now waits for the appropriate Windows logon or unlock event before
  starting, and transient virtual-channel initialization failures recover
  automatically instead of ending the session immediately.

- _dgw_: retry transient KDC connection drops ([#1863](https://github.com/Devolutions/devolutions-gateway/issues/1863)) ([de6c29e684](https://github.com/Devolutions/devolutions-gateway/commit/de6c29e68477c5629a3710775848f8c9cc9f80b1)) ([DGW-423](https://devolutions.atlassian.net/browse/DGW-423))

  The KDC proxy path sometimes sees a connection accepted and then dropped
  before a reply is returned (suspected DC-side load: connection
  throttling or port exhaustion), surfacing to clients as a 502 Bad
  Gateway. Direct KDC exchanges are now retried up to 3 times on such
  transient failures, spaced with equal-jitter exponential backoff (~1.5s
  / 3s / 6s) so a loaded KDC gets breathing room and concurrent retries do
  not synchronize into a storm. Permanent failures are still surfaced
  immediately, and the KDC target host is now shown at info level for
  easier diagnosis.

## 2026.2.3 (2026-06-24)

### Bug Fixes

- _jetsocat_: validate JMUX listener destination at CLI parse time ([#1823](https://github.com/Devolutions/devolutions-gateway/issues/1823)) ([eeb90df5a6](https://github.com/Devolutions/devolutions-gateway/commit/eeb90df5a687c58becd0d31eb1d83ffa65a36574))

  Previously, a `tcp-listen://<addr>/<destination>` argument without a
  port (e.g. a missing `:22`) was accepted at startup, but every incoming
  connection was then silently dropped with only a debug-level log. The
  tunnel appeared to work yet forwarded nothing.

  The listener destination is now parsed during CLI argument parsing, so a
  malformed destination fails immediately and visibly with a clear error,
  before any listener is bound.

- _dgw_: improve session-level tracing ([#1822](https://github.com/Devolutions/devolutions-gateway/issues/1822)) ([304ecf078a](https://github.com/Devolutions/devolutions-gateway/commit/304ecf078ac90cfaf788f80b32e2733579bb5d18))

- _dgw_: TRP live-shadow sizing + large-line panic ([#1816](https://github.com/Devolutions/devolutions-gateway/issues/1816)) ([9a0c1e6304](https://github.com/Devolutions/devolutions-gateway/commit/9a0c1e63043f394e48ea845a3b28c66f50c0e85d))

  Fixes two TRP-only issues in the terminal "live-shadow" streaming path by correcting terminal sizing metadata in emitted asciicast JSON and preventing panics when decoded lines exceed the caller's read buffer.

- _agent-installer_: pin Newtonsoft ToString overload to avoid GAC binding crash ([#1833](https://github.com/Devolutions/devolutions-gateway/issues/1833)) ([cd66dd1abd](https://github.com/Devolutions/devolutions-gateway/commit/cd66dd1abd8183c7c8daa612f9cc3106f3b89f2a)) ([DGW-396](https://devolutions.atlassian.net/browse/DGW-396))

  Fixes a failure where installing or reconfiguring the Devolutions Agent
  could roll back with a `MissingMethodException` on machines that already
  have an older Newtonsoft.Json in the Global Assembly Cache (GAC).

- _agent_: harden PSU Event Hub worker lifecycle ([#1830](https://github.com/Devolutions/devolutions-gateway/issues/1830)) ([1827007dd2](https://github.com/Devolutions/devolutions-gateway/commit/1827007dd23ff9557c8e25a05e3bc57ba4f0eaa4))

  Hardens the experimental PowerShell Universal Event Hub compatibility
  path so agent deployments are less likely to exhaust local PowerShell
  workers, leak completed results, or keep stuck scripts running
  indefinitely.

- _webapp_: pin asciinema-player to 3.8.2 ([#1820](https://github.com/Devolutions/devolutions-gateway/issues/1820)) ([b12e2adfab](https://github.com/Devolutions/devolutions-gateway/commit/b12e2adfabc03d3fa33bff7ee02ce6e44d3745b8)) ([DGW-394](https://devolutions.atlassian.net/browse/DGW-394))

  asciinema-player 3.9.0 reworked its WebSocket driver to use subprotocol
  negotiation, which the gateway terminal-stream WebSocket does not
  perform. As a result live terminal playback broke and showed "Stream
  ended". Pinning to 3.8.2 restores live terminal playback.

## 2026.2.2 (2026-06-05)

### Features

- _agent_: add PSU Event Hub compatibility (experimental) ([#1803](https://github.com/Devolutions/devolutions-gateway/issues/1803)) ([273ee66fc9](https://github.com/Devolutions/devolutions-gateway/commit/273ee66fc90a39de9177006103be5c3634f599b8))

  Adds PowerShell Universal Event Hub remote agent compatibility as an
  optional Devolutions Agent feature. This lets Devolutions Agent connect
  to PSU Event Hubs, receive command/script invocations, and return
  PSU-compatible PowerShell results without installing a separate PSU
  agent service.

### Bug Fixes

- _dgw,agent_: backwards-compatibility for update manifest V1 ([#1815](https://github.com/Devolutions/devolutions-gateway/issues/1815)) ([389ae7e2b9](https://github.com/Devolutions/devolutions-gateway/commit/389ae7e2b9e81a320ddbd42487870386a43a464d))

## 2026.2.1 (2026-06-03)

### Bug Fixes

- _dgw_: serve standalone web app and recording player static assets ([#1811](https://github.com/Devolutions/devolutions-gateway/issues/1811)) ([eb6c032627](https://github.com/Devolutions/devolutions-gateway/commit/eb6c0326273284cc9672f0b1005be30c6342e46b))

  The standalone web application and the recording player loaded their
  main page but failed to load any static assets (JS, CSS, fonts), which
  returned HTTP 500. As a result both UIs were effectively broken.

  Requests for sub-resources under /jet/webapp/client/ and /jet/jrec/play/
  now resolve correctly, restoring the standalone web application and the
  recording player.

## 2026.2.0 (2026-06-02)

Several newly introduced Gateway/Agent surfaces remain experimental and are
controlled by `__debug__.enable_unstable` (notably `/jet/tunnel/*`, and KDC
proxy credential-injection destination handling). Related infrastructure such
as core forwarding, KDC real-destination proxying, and Agent Tunnel runtime
activation is configured independently and may remain active outside this flag.

### Features

- _dgw_: refuse JREC push when recording storage is full ([9d5a6626b4](https://github.com/Devolutions/devolutions-gateway/commit/9d5a6626b491905efeb1bcac06406f98e85c94b7))

- _agent,gateway_: transparent routing through agent tunnel (experimental) ([#1741](https://github.com/Devolutions/devolutions-gateway/issues/1741)) ([9340a82c7f](https://github.com/Devolutions/devolutions-gateway/commit/9340a82c7fcb75bc937f2cddb5b33db1a7a19df6)) ([#1773](https://github.com/Devolutions/devolutions-gateway/issues/1773)) ([87be5cda1b](https://github.com/Devolutions/devolutions-gateway/commit/87be5cda1b2d285caee556d7a6e5983d83029f82)) ([#1775](https://github.com/Devolutions/devolutions-gateway/issues/1775)) ([6f692e75a7](https://github.com/Devolutions/devolutions-gateway/commit/6f692e75a7ebc5a3550562c21638454e92a7157b)) ([06706d033e](https://github.com/Devolutions/devolutions-gateway/commit/06706d033e80f97dbe5bcaef61ce63a67d3b1cc1)) ([#1789](https://github.com/Devolutions/devolutions-gateway/issues/1789)) ([26f23c02a4](https://github.com/Devolutions/devolutions-gateway/commit/26f23c02a41e02634bacf9be2d625a00d0b80345))

- _installer_: add install-time certificate checks ([b696ea1181](https://github.com/Devolutions/devolutions-gateway/commit/b696ea1181ab7025ece477288eb94e4cf5cb3cf9))

- _dgw_: Kerberos-based credential injection (experimental) ([#1768](https://github.com/Devolutions/devolutions-gateway/issues/1768)) ([8ceb2ad913](https://github.com/Devolutions/devolutions-gateway/commit/8ceb2ad9131ae591cc6d25336e8ca541a9e8662a))

- _dgw_: improved network scans ([#1776](https://github.com/Devolutions/devolutions-gateway/issues/1776)) ([a3aa448dac](https://github.com/Devolutions/devolutions-gateway/commit/a3aa448dac9af355cee1093f6ee762d93ff5ae61))

### Improvements

- _jetsocat_: embed Windows icon and version metadata ([#1793](https://github.com/Devolutions/devolutions-gateway/issues/1793)) ([c606a52fa7](https://github.com/Devolutions/devolutions-gateway/commit/c606a52fa71826067f6a969c0b416102243de14d))

### Bug Fixes

- _agent_: add OEM code page transcoding in Devolutions Agent ([#1780](https://github.com/Devolutions/devolutions-gateway/issues/1780)) ([b50e5d0fb3](https://github.com/Devolutions/devolutions-gateway/commit/b50e5d0fb3394878a5560328b92ef2c9d8659234)) ([DGW-370](https://devolutions.atlassian.net/browse/DGW-370))

## 2026.1.2 (2026-04-18)

### Features

- _dgw,agent_: agent self update and scheduled updates ([#1726](https://github.com/Devolutions/devolutions-gateway/issues/1726)) ([541abfeed2](https://github.com/Devolutions/devolutions-gateway/commit/541abfeed2982540365a99df47980959acb53e8a)) ([ARC-447](https://devolutions.atlassian.net/browse/ARC-447)) ([DGW-371](https://devolutions.atlassian.net/browse/DGW-371))

  - Devolutions Agent self-update using shim executable.
  - Scheduled updates.
  - `/jet/update` endpoint improvements (moved params to request body, deprecated query param).
  - New `/jet/update/schedule` endpoint for controlling on-machine update scheduling.
  - New GET endpoints for both `/jet/update` and `/jet/update/schedule`. Agent now provides new `update_status.json` for querying product update and schedule status.

### Bug Fixes

- _jetsocat_: `--log-term` was logging to stdout instead of stderr ([48242abb7e](https://github.com/Devolutions/devolutions-gateway/commit/48242abb7edaea757f46b3b7c23b905997fa00be))

  The `--log-term` flag was routing log output through stdout, polluting the MCP stdio JSON-RPC channel and any other stdout-based protocol. Fixed to use stderr, which is the correct descriptor for diagnostic output.

- _jetsocat_: always send JSON-RPC message on MCP proxy backend disconnect ([5a124c6c4b](https://github.com/Devolutions/devolutions-gateway/commit/5a124c6c4ba1ecd6c52fb90b7ba38288459a4860))

  When the backend MCP process disconnects, the proxy now always sends a protocol-level message to the client before exiting, instead of silently closing the stdio channel:

  - `SendError::Fatal` (write to broken backend): JSON-RPC error response (-32099) with the pending request id.
  - `ReadError::Fatal` with a pending request: JSON-RPC error response (-32099) so the client can correlate it with the outstanding request.
  - `ReadError::Fatal` with no pending request: a `$/proxy/serverDisconnected` notification so the client is informed even without an active request.

- _jetsocat_: properly JSON-escape error details in MCP proxy JSON-RPC error responses ([e4052b2709](https://github.com/Devolutions/devolutions-gateway/commit/e4052b27098e96e605cf6706c9e46bed2451f7c7))

- _dgw_: report disk space when recording dir does not exist yet ([#1746](https://github.com/Devolutions/devolutions-gateway/issues/1746)) ([10c9cd0d77](https://github.com/Devolutions/devolutions-gateway/commit/10c9cd0d7798adf3c0a2551dd593bcfe4faea0c3)) ([DGW-372](https://devolutions.atlassian.net/browse/DGW-372))

  When the recording folder has not been created yet, `GetDiskFreeSpaceExW` / `statvfs` failed with OS error 3 because the path did not exist, causing `recording_storage_total_space` and `recording_storage_available_space` to be absent from the heartbeat response. Fix by walking up to the nearest existing ancestor before querying disk space.

- _dgw_: add warn logs to shadow recording error paths ([#1749](https://github.com/Devolutions/devolutions-gateway/issues/1749)) ([773104086f](https://github.com/Devolutions/devolutions-gateway/commit/773104086f9a672469d03b7b0d3334cc8ce44884)) ([DGW-373](https://devolutions.atlassian.net/browse/DGW-373))

  Added `warn!` logs to all 4 `InternalError` (close code 4002) branches in the `shadow_recording` handler. Previously, these error paths silently closed the WebSocket with no diagnostic output, making production debugging nearly impossible.

- _dgw_: resolve WER APIs dynamically to support Windows Server 2016 ([#1751](https://github.com/Devolutions/devolutions-gateway/issues/1751)) ([7fe1038225](https://github.com/Devolutions/devolutions-gateway/commit/7fe10382252b578ce4e4969eb9322c7f1b191072)) ([DGW-368](https://devolutions.atlassian.net/browse/DGW-368))

  `WerRegisterExcludedMemoryBlock` is absent from `wer.dll` on Windows Server 2016 RTM (NT 10.0.14393). The static import introduced in v2026.1.1 caused the Windows loader to refuse starting `DevolutionsGateway.exe` on those hosts. Replaced with runtime resolution via `GetModuleHandleW` / `GetProcAddress`, cached in a `OnceLock`. The binary now starts on any Windows 10/Server 2016 build and silently skips WER dump exclusion when the API is unavailable.

- _agent_: configure features correctly during silent install by passing feature states via CustomActionData ([108d2efdfb](https://github.com/Devolutions/devolutions-gateway/commit/108d2efdfba6a8720d9661d58f8e683397886637)) ([DGW-374](https://devolutions.atlassian.net/browse/DGW-374))

- _agent_: propagate registry open errors during agent install detection ([14295159](https://github.com/Devolutions/devolutions-gateway/commit/14295159060c025c388d6fbdab7c5040d08bcff6)) ([DGW-375](https://devolutions.atlassian.net/browse/DGW-375))

- _dgw_: overhaul Linux RPM/DEB packaging ([#1747](https://github.com/Devolutions/devolutions-gateway/issues/1747)) ([a18e6b92d2](https://github.com/Devolutions/devolutions-gateway/commit/a18e6b92d2284e371a0d17866259cbba67d706aa)) ([DGW-366](https://devolutions.atlassian.net/browse/DGW-366))

  RPM: bundle the systemd unit file directly (eliminating the `service register` call), ship a systemd preset file so the service is enabled on fresh RHEL/Rocky install, use `systemd-rpm-macros` for correct lifecycle semantics, fix `prerm`/`postrm` scripts, harden config directory permissions to 750. DEB: mirror RPM service lifecycle semantics (enable on fresh install but do not start; try-restart on upgrade), harden config directory permissions to 750, add `Description=` to unit file. Both packages print a post-install message directing the admin to configure and start the service.

## 2026.1.1 (2026-04-01)

### Features

- _installer_: warn on, instead of hiding, unvalidated certificates ([#1697](https://github.com/Devolutions/devolutions-gateway/issues/1697)) ([40a4247279](https://github.com/Devolutions/devolutions-gateway/commit/40a424727916c0a27fef6fd6bb3bb1f8e2d0c8f0)) ([DGW-356](https://devolutions.atlassian.net/browse/DGW-356))

  When searching for a certificate in the system store we call
  `X509Certificate2Collection.Find` with the `validOnly` parameter set to
  `true`.

  > validOnly
  Boolean
  true to allow only valid certificates to be returned from the search;
  otherwise, false.

  The performs basic validation, and only returns valid certificates.

  However, the result is confusing for users as they don't realize that
  the certificate they are searching for is invalid, they think that the
  search isn't working.

  Instead, we now return _all_ certificates but if the certificate is
  determined to be invalid, we flag it in the UI with a warning icon and a
  text explanation.

- _installer_: add a German localization ([cb63344500](https://github.com/Devolutions/devolutions-gateway/commit/cb63344500ef0deed595c4f77a7229a5d3da52a7)) ([DGW-357](https://devolutions.atlassian.net/browse/DGW-357))

- _jetsocat_: add warning field to doctor diagnostic output ([1f8e7a0441](https://github.com/Devolutions/devolutions-gateway/commit/1f8e7a0441880cdfd18715bc3af4761c0ab0a055))

  Adds support for surfacing warnings in the doctor tool's diagnostic
  output, allowing external tools to distinguish between complete success,
  success with warnings, and failure.

  The diagnostic JSON output now includes an optional "warning" field, and
  the human-readable output displays a warning emoji (⚠️) instead of a
  success checkmark (✅) when warnings are present.

  This enables better integration with external monitoring and diagnostic
  tools that need to detect and report warning conditions even when the
  overall diagnostic succeeds.

- _jetsocat_: add SAN and EKU diagnostics to doctor module ([251795b0f5](https://github.com/Devolutions/devolutions-gateway/commit/251795b0f51c09cdedcfb351e0fb9f3c0d882bde)) ([DGW-350](https://devolutions.atlassian.net/browse/DGW-350))

  Add certificate extension checks mirroring the gateway's TlsVerifyStrict
  validation. Each TLS backend (rustls, openssl, schannel) now runs two new
  diagnostics on the end-entity certificate:

  - check_san_extension: verifies the Subject Alternative Name extension is present
  - check_server_auth_eku: verifies the Extended Key Usage includes serverAuth

- _dgw_: add periodic keyframe forcing for improved seekability ([#1705](https://github.com/Devolutions/devolutions-gateway/issues/1705)) ([9619444aea](https://github.com/Devolutions/devolutions-gateway/commit/9619444aea53cbc9a94c9e712d2fdc581806aef6)) ([DGW-358](https://devolutions.atlassian.net/browse/DGW-358))

- _jetsocat_: detect missing intermediate certificate in doctor ([#1727](https://github.com/Devolutions/devolutions-gateway/issues/1727)) ([ea52ff75ca](https://github.com/Devolutions/devolutions-gateway/commit/ea52ff75ca950e9e8ba8f1e5123a3e05e229dec9)) ([DGW-349](https://devolutions.atlassian.net/browse/DGW-349))

  When a TLS server presents only the leaf certificate (or leaf + root CA
  but no intermediate), clients fail with an opaque "unknown issuer" error
  that is hard to diagnose.

  The doctor command now performs a structural analysis of the presented
  chain before invoking the trust engine:

  - If the chain contains only a leaf and no certificate whose Subject
  matches the leaf's Issuer, a warning "an intermediate certificate is
  likely missing" is attached to the read-chain diagnostic.
  - On chain verification failure (UnknownIssuer /
  CERT_TRUST_IS_PARTIAL_CHAIN / CERT_TRUST_IS_UNTRUSTED_ROOT), actionable
  help "intermediate certificate is likely missing" is shown instead of
  the generic "unknown issuer" message.
  - Omitting the root CA (the normal server configuration) does not
  trigger the warning.
  - Self-signed (root-only) certificates are also not flagged.

- _dgw_: encrypt in-memory credentials at rest with ChaCha20-Poly1305 ([#1689](https://github.com/Devolutions/devolutions-gateway/issues/1689)) ([86775146ed](https://github.com/Devolutions/devolutions-gateway/commit/86775146edd59e0cfae4a017520beb757a6f2b04)) ([DGW-326](https://devolutions.atlassian.net/browse/DGW-326))

  Add ChaCha20-Poly1305 encryption for credentials stored in the
  credential store. Passwords are encrypted at rest with a randomly generated 256-bit
  master key held in a protected page.

  The page protection hardening is performed using the best available OS
  hardening in a best-effort basis:

  - Windows: VirtualLock, guard pages (PAGE_NOACCESS), PAGE_READONLY after
   write, WerRegisterExcludedMemoryBlock for WER crash report exclusion.
  - Linux:   mlock, guard pages (PROT_NONE), PROT_READ after write,
            madvise(MADV_DONTDUMP) for core dump exclusion.
  - All:     zeroize-before-free on drop; plain heap fallback with
            zeroize-on-drop on unsupported platforms.

  In concrete terms: this protects users from leaking important secrets in
  the event of a memory dump captured for debugging purposes.

### Bug Fixes

- _dgw_: fix adaptive frame skipping during EOF waits in session shadowing ([#1678](https://github.com/Devolutions/devolutions-gateway/issues/1678)) ([a1566fd0f9](https://github.com/Devolutions/devolutions-gateway/commit/a1566fd0f94394c992818a0c7ab08a0989ce2f4f)) ([DGW-341](https://devolutions.atlassian.net/browse/DGW-341))

  Fixes video playback freezing permanently during live session shadowing.
  After brief pauses in the recording stream (e.g., during network hiccups
  or slow file writes), the shadow player would stop rendering new frames
  entirely, requiring a session restart.

  With this fix, shadow sessions now recover gracefully from temporary
  recording pauses, maintaining smooth video playback throughout the
  session.

- _installer_: prevent issues with deferred properties containing semi-colons ([e031fa32b1](https://github.com/Devolutions/devolutions-gateway/commit/e031fa32b1d094ac26556d867a31d1fd901f316a)) ([DGW-359](https://devolutions.atlassian.net/browse/DGW-359))

- _dgw_: add codec-aware VP9 keyframe detection ([#1702](https://github.com/Devolutions/devolutions-gateway/issues/1702)) ([737b750425](https://github.com/Devolutions/devolutions-gateway/commit/737b7504253c395dd540cc987eda432de8d35792))

  Add VP9 keyframe detection alongside existing VP8 support, based on
  the VP9 bitstream specification (profiles 0-3). Thread the `VpxCodec`
  type through the iterator and block tag layers so keyframe checks use
  the correct codec-specific logic. Set `VpxEncoderPreset::BestPerformance`
  on the re-encoding encoder for improved throughput during session shadowing.

- _dgw_: improve unified shutdown correctness ([#1703](https://github.com/Devolutions/devolutions-gateway/issues/1703)) ([9e417f9006](https://github.com/Devolutions/devolutions-gateway/commit/9e417f9006cfb1cd986eb9f4d8baa873adac539c))

  Replace scattered shutdown mechanisms with a single `tokio::sync::watch`
  channel as the source of truth. Handle task now signals `ClientDisconnected`
  on client disconnect and uses `select!` on `ws_frame.next()` for shutdown
  awareness. Bridge task is aborted on `webm_stream` exit to prevent
  `control_task` from hanging indefinitely.

- _dgw_: update cadeau native library to v2026.3.13.0 ([#1708](https://github.com/Devolutions/devolutions-gateway/issues/1708)) ([836bbedbf8](https://github.com/Devolutions/devolutions-gateway/commit/836bbedbf8e31a308055a5c53430ee1d98ed7fcf)) ([DVLS-14057](https://devolutions.atlassian.net/browse/DVLS-14057)) ([DGW-363](https://devolutions.atlassian.net/browse/DGW-363))

- _dgw_: fix service subcommand parsing ([#1710](https://github.com/Devolutions/devolutions-gateway/issues/1710)) ([aa8805aa87](https://github.com/Devolutions/devolutions-gateway/commit/aa8805aa87f7dee287d21b76ce09f98266cdfcd6)) ([DGW-360](https://devolutions.atlassian.net/browse/DGW-360))

- _dgw_: fix minimum glibc version in deb manifest ([#1716](https://github.com/Devolutions/devolutions-gateway/issues/1716)) ([674818a4d0](https://github.com/Devolutions/devolutions-gateway/commit/674818a4d01c09cb3d77c13d5aca48d253886d73)) ([DGW-361](https://devolutions.atlassian.net/browse/DGW-361))

  We cross-compile against an ubuntu-18.04 sysroot (via cbake), which
  ships glibc 2.27, not 2.31.

- _dgw_: fix RPM webapp directories installed under wrong names ([#1717](https://github.com/Devolutions/devolutions-gateway/issues/1717)) ([1cbb8b9f59](https://github.com/Devolutions/devolutions-gateway/commit/1cbb8b9f59e2a4ef883de35952d7f3adf3c8b22a)) ([DGW-362](https://devolutions.atlassian.net/browse/DGW-362))

  fpm installs a source directory *by name* inside the destination when
  given a bare directory path. Specifying explicit target paths ensures
  webapp/client and webapp/player are consistent with the DEB package.

- _jetsocat_: fix schannel doctor backend ([de4747c937](https://github.com/Devolutions/devolutions-gateway/commit/de4747c937831540a4b61eda56fd7e904e205a8c))

  Set end_entity_info in schannel_read_chain for the leaf certificate, so
  that cert checks work when loading a chain from a PEM file.

- _dgw_: fix RPM webapp directories installed under wrong names ([#1722](https://github.com/Devolutions/devolutions-gateway/issues/1722)) ([5668b18384](https://github.com/Devolutions/devolutions-gateway/commit/5668b18384a84696db7bca0e574ee41ff5051427)) ([DGW-362](https://devolutions.atlassian.net/browse/DGW-362))

  fpm installs a source directory *by name* inside the destination when
  given a bare directory path. This is identical to #1717 but targets the
  currently active code path found in tlk.ps1.

- _dgw_: reduce log noise for missing recording storage disk ([#1728](https://github.com/Devolutions/devolutions-gateway/issues/1728)) ([cceb72b21f](https://github.com/Devolutions/devolutions-gateway/commit/cceb72b21fb9086a93509719bee3f605c9a63333)) ([DGW-353](https://devolutions.atlassian.net/browse/DGW-353))

  When the recording storage disk cannot be found during a heartbeat or
  preflight check, only the first occurrence is now logged at WARN.
  Subsequent repeated occurrences are downgraded to DEBUG until the disk
  becomes available again, at which point the condition can surface at
  WARN once more. The recording path is included in the log event for
  context.

- _dgw_: support network drives and UNC paths for recording storage space on Windows ([#1729](https://github.com/Devolutions/devolutions-gateway/issues/1729)) ([f2da923b1e](https://github.com/Devolutions/devolutions-gateway/commit/f2da923b1ef4c4cf627b1f562d924f7d9a254218)) ([DGW-354](https://devolutions.atlassian.net/browse/DGW-354))

- _dgw_: use statvfs for recording storage space on Unix ([#1730](https://github.com/Devolutions/devolutions-gateway/issues/1730)) ([b5de812542](https://github.com/Devolutions/devolutions-gateway/commit/b5de812542a8ccc4c5d000fe886edf15f9e12664)) ([DGW-355](https://devolutions.atlassian.net/browse/DGW-355))

  Replaces the sysinfo disk-enumeration approach on Linux/macOS with a
  direct statvfs(2) call against the configured recording path. This fixes
  incorrect or missing space values for network filesystems (NFS,
  CIFS/Samba) and any mount point the previous heuristic could not
  resolve.

### Build

- _jetsocat_: enable detect-proxy for Windows jetsocat builds ([#1721](https://github.com/Devolutions/devolutions-gateway/issues/1721)) ([d51d0c4cec](https://github.com/Devolutions/devolutions-gateway/commit/d51d0c4cecafc90bef91763a00c094e59d2f3d5a))

## 2026.1.0 (2026-02-23)

### Features

- _agent-installer_: deploy desktop agent in main feature ([5422ae5eed](https://github.com/Devolutions/devolutions-gateway/commit/5422ae5eed086e9ad8a451df7a7b23e81c692ac4)) 

- _agent_: UX improvement for desktop agent app ([ec76aa4f48](https://github.com/Devolutions/devolutions-gateway/commit/ec76aa4f48e6a6978bae63313bebead36b08fd38)) 

- _agent-installer_: auto launch desktop app on install ([aad097b8e4](https://github.com/Devolutions/devolutions-gateway/commit/aad097b8e446dee5a247d6a366ee40d5a20635a3)) 

- _dgw_: add CredSSP certificate configuration keys ([#1676](https://github.com/Devolutions/devolutions-gateway/issues/1676)) ([443e5f0b02](https://github.com/Devolutions/devolutions-gateway/commit/443e5f0b02661c50b0e61cd69e929c5080da967b)) 

  Add optional `CredSspCertificateFile`, `CredSspPrivateKeyFile` and `CredSspPrivateKeyPassword`
  configuration keys allowing usage of a different certificate for CredSSP
  credential injection instead of the main TLS certificate. When unset,
  the existing TLS certificate is used (no behavior change).

- _dgw_: generate self-signed certificate when no TLS cert is configured for CredSSP ([#1682](https://github.com/Devolutions/devolutions-gateway/issues/1682)) ([e4a1b121f8](https://github.com/Devolutions/devolutions-gateway/commit/e4a1b121f8c0da47ed1d9f84a4aaf273c8a882b0)) 

  When neither a CredSSP-specific certificate nor a main TLS certificate
  is configured, automatically generate a self-signed certificate for
  CredSSP credential injection.

### Bug Fixes

- _agent-installer_: specify ARM64 platform for ARM64 agent installer ([43266e8dba](https://github.com/Devolutions/devolutions-gateway/commit/43266e8dba3794e5bbd26d1b981a0cc418699885)) 

- _agent-installer_: cleanup of agent installer ([a5ebf58c7a](https://github.com/Devolutions/devolutions-gateway/commit/a5ebf58c7aea4551940e48db561ca027f4b57fee)) 

### Performance

- _dgw_: improve real-time performance of session shadowing ([#1662](https://github.com/Devolutions/devolutions-gateway/issues/1662)) ([ea2e6a8334](https://github.com/Devolutions/devolutions-gateway/commit/ea2e6a8334404c03f823cfd9e380cbe58ee8bdc7)) ([DGW-341](https://devolutions.atlassian.net/browse/DGW-341)) 

## 2025.3.4 (2026-02-04)

### Security

- _dgw_: redact passwords in preflight API debug logs ([#1613](https://github.com/Devolutions/devolutions-gateway/issues/1613)) ([cc09f344c1](https://github.com/Devolutions/devolutions-gateway/commit/cc09f344c175ec2dca37c1045d51ca454ca911f4)) ([DGW-324](https://devolutions.atlassian.net/browse/DGW-324)) 

  Passwords in provision-credentials preflight requests are now redacted
  when logged at DEBUG level, preventing credential leakage in logs. The
  redaction applies to all password fields recursively, replacing them
  with "***REDACTED***" while preserving other request details for
  debugging.

### Features

- _agent_: add debug updater overrides ([#1610](https://github.com/Devolutions/devolutions-gateway/issues/1610)) ([8703bc430e](https://github.com/Devolutions/devolutions-gateway/commit/8703bc430ec3f2108d482ffb3b7271a9e3ef604a)) 

  Adds debug configuration switches for the updater so developers can test
  local productinfo and packages:
  - Supports overriding productinfo URL (including file://) and validates
  CDN URLs by default.
  - Allows opt-in unsafe URLs for local testing and optional skipping of
  hash/MSI signature validation.
  - Productinfo loader and package downloader now handle file:// sources

- _installer_: allow untrusted certificates for key downloads ([#1635](https://github.com/Devolutions/devolutions-gateway/issues/1635)) ([0a04f823c6](https://github.com/Devolutions/devolutions-gateway/commit/0a04f823c608f7c099489ed8896c15fb04d38074)) 

  Using the installer, the user has the option to download the provisioner
  public key direct from a DVLS instance. However, if the DVLS certificate
  was not trusted this would fail with a nondescript error message
  ("failed to send request").
  
  Now, the user will be prompted to accept an untrusted certificate.
  Certificate exceptions are serialized in a semi-colon delimited text
  string in the form:

- _webapp_: update SSH package with deprecated algorithm and keyboard interactive auth support ([#1642](https://github.com/Devolutions/devolutions-gateway/issues/1642)) ([9f0666cd7c](https://github.com/Devolutions/devolutions-gateway/commit/9f0666cd7ccf57582a197c84c5545071976d2b18)) ([DGW-327](https://devolutions.atlassian.net/browse/DGW-327)) 

  Update @devolutions/web-ssh-gui from 0.4.0 to 0.6.2 with the following
  improvements:
  
  - Add Keyboard_Interactive authentication mode for SSH connections
  - Support for deprecated SSH algorithms (for legacy server
  compatibility)
  - Fix deadlock between terminal visibility and host key verification
  - Library now emits connected status when WebSocket connects, allowing
  users to see and respond to host key verification prompts

- _dgw_: add support for credential injection for RDCleanPath ([#1614](https://github.com/Devolutions/devolutions-gateway/issues/1614)) ([a881961328](https://github.com/Devolutions/devolutions-gateway/commit/a88196132846c0cd0c0a2ee403576c9d3327f2f9)) 

  This allows web clients to benefit from the proxy-based credential injection features.

- _agent_: RDM messages and pipe passthrough logic ([#1538](https://github.com/Devolutions/devolutions-gateway/issues/1538)) ([198fce96ba](https://github.com/Devolutions/devolutions-gateway/commit/198fce96ba58be49680a055617a573c45932df2b)) ([PI-651](https://devolutions.atlassian.net/browse/PI-651)) 

  Adds RDM (Remote Desktop Manager) message handling capabilities to
  devolutions-session, enabling bidirectional communication between the
  agent and RDM through the NOW protocol over the named pipe.

- _webapp_: upgrade to Angular 20 and PrimeNG 20 ([#1652](https://github.com/Devolutions/devolutions-gateway/issues/1652)) ([607ef38127](https://github.com/Devolutions/devolutions-gateway/commit/607ef3812720edc29724479e9db6ef4773887d5c)) 

  Upgrades the standalone webapp to Angular 20 and PrimeNG 20. This keeps the
  frontend on current, supported framework versions and enables continued UI
  improvements with the latest PrimeNG components.

- _dgw,agent_: add HTTP/SOCKS proxy configuration support ([#1639](https://github.com/Devolutions/devolutions-gateway/issues/1639)) ([57ade80d14](https://github.com/Devolutions/devolutions-gateway/commit/57ade80d146e96eebd73eeec1b72fb7cbc4928b3)) ([DGW-328](https://devolutions.atlassian.net/browse/DGW-328)) 

  Adds configurable HTTP/HTTPS/SOCKS4/SOCKS5 proxy support for outbound
  requests in both Gateway and Agent. Proxy settings can be configured
  manually or auto-detected from environment variables (HTTP_PROXY,
  HTTPS_PROXY, NO_PROXY) or system settings (per-user and machine-wide
  settings with WinHTTP fallback on Windows, `/etc/sysconfig/proxy` on
  RHEL/SUSE systems, SCDynamicStoreCopyProxies() on macOS).
  
  This replaces reqwest's system-proxy feature with the proxy_cfg crate
  for better system integration and per-URL proxy selection, improving
  support for PAC files and complex enterprise proxy environments.

- _agent_: add window recording support via now proto dvc ([#1583](https://github.com/Devolutions/devolutions-gateway/issues/1583)) ([4e183f0121](https://github.com/Devolutions/devolutions-gateway/commit/4e183f01210f3ba4b2b9f871e4e6351b355aaafb)) ([ARC-353](https://devolutions.atlassian.net/browse/ARC-353)) 

  Adds window recording support to the Devolutions Agent. The
  implementation uses Windows event hooks to receive foreground window
  change notifications and optional polling to detect title changes within
  the same window.

### Bug Fixes

- _agent_: improve error reporting when checking for updates ([#1602](https://github.com/Devolutions/devolutions-gateway/issues/1602)) ([f11b4567bf](https://github.com/Devolutions/devolutions-gateway/commit/f11b4567bfd3b88c3460fbbd5aeffc889608652b)) 

- _dgw_: improve system store certificate resolver error logging ([#1619](https://github.com/Devolutions/devolutions-gateway/issues/1619)) ([819de83454](https://github.com/Devolutions/devolutions-gateway/commit/819de83454673b09c98af7ac826999397dd9a077)) ([DGW-320](https://devolutions.atlassian.net/browse/DGW-320)) 

  The system store certificate resolver now accumulates and displays
  detailed key acquisition errors at the default log level when no
  suitable certificate is found. Previously, these errors (such as "keyset
  does not exist" / error code 0x80090016) were only visible at DEBUG
  level, making it difficult to diagnose issues like missing private key
  permissions for the NETWORK SERVICE user.
  
  The error message now includes specific failure details for each
  certificate attempt, including both key acquisition and signing key
  creation failures.

- _installer_: allow certificate passwords to contain single quotes ([9a9f31ad71](https://github.com/Devolutions/devolutions-gateway/commit/9a9f31ad71d1f0c9d6e879dc159b969e33aa1978)) 

- _dgw_: downgrade benign client disconnects from ERROR to DEBUG ([#1620](https://github.com/Devolutions/devolutions-gateway/issues/1620)) ([592da4dbbc](https://github.com/Devolutions/devolutions-gateway/commit/592da4dbbcbfd413e4b7ca4f82a04dc6001aeee5)) ([DGW-319](https://devolutions.atlassian.net/browse/DGW-319)) 

  Reduces log noise by treating common socket disconnections (BrokenPipe,
  ConnectionReset, UnexpectedEof) as benign events during HTTP/HTTPS
  serving and TLS handshake. These disconnects typically occur from health
  checks, port scanners, aborted browser requests, or early connection
  termination, and do not indicate server faults.
  
  ERROR logs now only appear for genuine server issues, making it easier
  to identify actionable problems in production deployments.

- _dgw_: self-signed TLS certificate generation of the Docker image build ([#1650](https://github.com/Devolutions/devolutions-gateway/issues/1650)) ([53b1c1801a](https://github.com/Devolutions/devolutions-gateway/commit/53b1c1801a5f33fd81b16a6e2f4a44c4c55b9d44)) 

  Fixes this error:
  ```
  Get-Content: Cannot find path '/tmp/gateway-{hostname}.pem' because it does not exist.
  Exception: Empty certificate chain!
  ```
  Hit when generating the self-signed TLS certificate generation in the Docker entrypoint.

- _dgw_: honor TCP_PORT in Linux container entrypoint ([#1667](https://github.com/Devolutions/devolutions-gateway/issues/1667)) ([4fa5ae984a](https://github.com/Devolutions/devolutions-gateway/commit/4fa5ae984a1e6402912bdecf4ac7556719bc77e3)) 

  Fixes an issue where the TCP_PORT environment variable was ignored by
  the Linux Docker entrypoint.
  Even when TCP_PORT was set, the gateway continued to use the default TCP
  port.
  This change ensures the gateway now correctly applies the configured
  TCP_PORT value at startup.

- _agent_: add RDM multi-instance support for Jump messages ([#1669](https://github.com/Devolutions/devolutions-gateway/issues/1669)) ([3c97b11ac6](https://github.com/Devolutions/devolutions-gateway/commit/3c97b11ac6b60f746a49bba20f274b993409961f)) ([RDMW-21183](https://devolutions.atlassian.net/browse/RDMW-21183)) 

  Add RDM multi-instance support for Jump messages (separate named pipe
  for each RDM instance in session)

### Build

- _dgw_: add ARM64 Docker image support ([#1607](https://github.com/Devolutions/devolutions-gateway/issues/1607)) ([b2f5172d0b](https://github.com/Devolutions/devolutions-gateway/commit/b2f5172d0b110ac980a681a7bb99d342f929059a)) ([DGW-325](https://devolutions.atlassian.net/browse/DGW-325)) 

  Adds native ARM64 Docker images for Devolutions Gateway, enabling
  deployment on ARM-based devices like Raspberry Pi and AWS Graviton
  instances with full native performance. Multi-arch manifests
  automatically select the correct image for the user's platform.

## 2025.3.3 (2025-12-02)

### Features

- _webapp_: update VNC and RDP clients ([#1533](https://github.com/Devolutions/devolutions-gateway/issues/1533)) ([a09dcf41ea](https://github.com/Devolutions/devolutions-gateway/commit/a09dcf41eab5377dfc3f32723df6dfc5cb76ec70)) 

  * VNC: Prevent a custom pixel format from being set if _Tight JPEG_ or _Tight
  PNG_ is enabled.
  * VNC: Fixed an issue where _Zlib_ encoding was always advertised to the
  server, regardless of the chosen _ARD_ quality.
  * RDP: Fixed an issue where the clipboard data was not sent to the server
  right after the connection.
  * RDP: Fixed the `lastSentClipboardData` being null in the
  `onForceClipboardCallback`.
  * RDP: Added human-readable descriptions for `RDCleanPath` errors.
  * VNC: Update cryptographic libraries for _VNC_.

- _installer_: download public key from DVLS ([44aab79ad1](https://github.com/Devolutions/devolutions-gateway/commit/44aab79ad17d5622747c19368a6aa356d0e4d1f4)) 

- _installer_: allow CLI generation on release builds ([f9665c2759](https://github.com/Devolutions/devolutions-gateway/commit/f9665c27591412150a63f11aa6244fde30b88b2a)) 

- _jetsocat_: add concurrent reads support for MCP proxy ([#1560](https://github.com/Devolutions/devolutions-gateway/issues/1560)) ([acf770f5bc](https://github.com/Devolutions/devolutions-gateway/commit/acf770f5bcfcdbc740c9e4bb724c4351eae3f84b)) ([DGW-314](https://devolutions.atlassian.net/browse/DGW-314)) 

  Refactor MCP proxy to support server-initiated messages (notifications,
  progress updates, and server -> client requests) by enabling concurrent
  reads from both client and server.

- _dgw_: TLS thumbprint anchoring ([#1570](https://github.com/Devolutions/devolutions-gateway/issues/1570)) ([b3369646bf](https://github.com/Devolutions/devolutions-gateway/commit/b3369646bf1b0ca93e11994fe4fab42785dc626f)) ([DGW-318](https://devolutions.atlassian.net/browse/DGW-318)) 

  Allow "unsecure" TLS if the client provides a thumbprint and the peer
  certificate matches it.

- _agent_: implement DVC remote exec detached mode ([#1567](https://github.com/Devolutions/devolutions-gateway/issues/1567)) ([1417db9df6](https://github.com/Devolutions/devolutions-gateway/commit/1417db9df617a32c13cb8e37a77b4ae7c6692246)) ([[ARC-411](https://devolutions.atlassian.net/browse/ARC-411)](https://devolutions.atlassian.net/browse/[ARC-411](https://devolutions.atlassian.net/browse/ARC-411))) 

  Adds fire-and-forget remote execution via the now proto DVC.
  
  Previously, all execution types (except Run) waited for the process exit
  code and tracked the execution session, but this behavior is not always
  what the user expects. This PR changes that and adds an option to
  specify if fire and forget mode is needed (return result right after
  process is spawned.

- _agent,dgw_: add Hub Service auto-updater support ([#1557](https://github.com/Devolutions/devolutions-gateway/issues/1557)) ([330cefef73](https://github.com/Devolutions/devolutions-gateway/commit/330cefef73649efa04aa2d25e479488df9e3b8e9)) 

- _dgw_: add multi-provider AI Gateway ([#1588](https://github.com/Devolutions/devolutions-gateway/issues/1588)) ([b11f050d36](https://github.com/Devolutions/devolutions-gateway/commit/b11f050d36ef2b7d096cb18b96cb0a09e11f9aa0)) 

  Adds an experimental AI Gateway feature that provides a unified proxy
  for multiple AI provider APIs through Devolutions Gateway. This enables
  centralized API key management, consistent authentication, and
  simplified access to various AI services from a single endpoint.
  
  Supports seven providers with OpenAI-compatible and
  provider-specific endpoints, featuring transparent proxying, SSE
  streaming support, and flexible configuration through both JSON config
  and environment variables.
  
  Supported providers:
  - Mistral AI (cloud API)
  - OpenAI (cloud API)
  - Anthropic Claude (cloud API with custom message format)
  - OpenRouter (unified multi-provider API)
  - Azure OpenAI (deployment-based Azure service)
  - Ollama (local, OpenAI-compatible, optional auth)
  - LM Studio (local, OpenAI-compatible, optional auth)
  
  Requires enable_unstable: true in debug configuration.

- _agent_: migrate from productinfo.htm to productinfo.json format ([#1591](https://github.com/Devolutions/devolutions-gateway/issues/1591)) ([aaf515686f](https://github.com/Devolutions/devolutions-gateway/commit/aaf515686ffc7ff0e8071366ae3458996d29e095)) 

  Replaces the legacy flat key-value productinfo.htm format with a
  structured JSON format that provides better organization and
  extensibility. The new format supports multiple release channels
  (Current, Beta, Update, Stable) and includes explicit architecture and
  file type metadata.

### Improvements

- _jetsocat_: detect broken pipe and stop MCP proxy gracefully ([#1544](https://github.com/Devolutions/devolutions-gateway/issues/1544)) ([d3222061e1](https://github.com/Devolutions/devolutions-gateway/commit/d3222061e1b6ec503fb4571ab85b99ca3db600a0)) 

  When the MCP server connection breaks (process died, pipe closed), the
  proxy now detects this and stops forwarding requests instead of
  continuing to fail on each subsequent request.

- _dgw_: display the full trace for forward errors ([#1550](https://github.com/Devolutions/devolutions-gateway/issues/1550)) ([e74e57f809](https://github.com/Devolutions/devolutions-gateway/commit/e74e57f809ec472a3e0d402825f5f9c950ddd078)) 

- _installer_: improve debouncer robustness, legibility of port check result ([a3f642407c](https://github.com/Devolutions/devolutions-gateway/commit/a3f642407c46b9da2b6380521e52690b24c6cd33)) 

- _installer_: update localization ([eff50da336](https://github.com/Devolutions/devolutions-gateway/commit/eff50da336629903a3b9d38373ddf81d6b1a06c3)) 

- _dgw_: [**breaking**] switch traffic audit IDs from INTEGER to ULID ([#1597](https://github.com/Devolutions/devolutions-gateway/issues/1597)) ([b443f93f44](https://github.com/Devolutions/devolutions-gateway/commit/b443f93f4494896d18b7f79d09fa0120520b6845)) ([DGW-321](https://devolutions.atlassian.net/browse/DGW-321)) 

  Replace INTEGER PRIMARY KEY with 16-byte BLOB (ULID) for traffic audit
  event IDs to avoid overflow issues with persisted, ever-increasing IDs.
  
  - Auto-detect old INTEGER schema via PRAGMA table_info and reset
  database
  - Store ULIDs as 16-byte BLOBs (lexicographically sortable)

- _agent_: improve productinfo.json parsing with lenient error handling ([#1595](https://github.com/Devolutions/devolutions-gateway/issues/1595)) ([75a5879b95](https://github.com/Devolutions/devolutions-gateway/commit/75a5879b95bf244ecea882c728c30fa5ed760a74)) 

### Bug Fixes

- _webapp_: fix TS errors on invalid config ([#1532](https://github.com/Devolutions/devolutions-gateway/issues/1532)) ([fde1c0de12](https://github.com/Devolutions/devolutions-gateway/commit/fde1c0de12fcbe723d84fbcf74de7676ec2bd501)) 

- _installer_: fix UI at high scaling factors ([abbdd6ad65](https://github.com/Devolutions/devolutions-gateway/commit/abbdd6ad65d00725ffe9b98b1b4248acf36b8b1e)) 

- _installer_: fix broken hyperlinks ([dfa4608d91](https://github.com/Devolutions/devolutions-gateway/commit/dfa4608d916567cde4dcd3b8f6896f3ba27d43be)) 

- _installer_: fix a (handled) NRE that was nonetheless annoying in debug ([25ed8b2c00](https://github.com/Devolutions/devolutions-gateway/commit/25ed8b2c00b9d28c29a837f572c18d982fee01b1)) 

- _installer_: avoid crashes on server core ([e432ad092e](https://github.com/Devolutions/devolutions-gateway/commit/e432ad092eb56aaac28616ddaaa76ecc3b9e6be1)) 

- _installer_: add missing file to csproj ([51fd11088d](https://github.com/Devolutions/devolutions-gateway/commit/51fd11088dd2afa689be30dac85154d6f8bba664)) 

- _installer_: UI glitch caused by tab stops ([52979494ff](https://github.com/Devolutions/devolutions-gateway/commit/52979494ffb095d9063d2d09804a4c66cf6cf490)) 

- _installer_: public key action pick up downloaded file ([378ffbe915](https://github.com/Devolutions/devolutions-gateway/commit/378ffbe91509fd10c2015df801d99c5bac4ff4b4)) 

- _dgw_: fix a bug preventing mstsc to work with the RDP proxy ([#1576](https://github.com/Devolutions/devolutions-gateway/issues/1576)) ([7a0c1f5437](https://github.com/Devolutions/devolutions-gateway/commit/7a0c1f5437b03746383b0e5a7d97a7a85f94ed11)) 

- _dgw,agent_: improve systemd integration ([#1549](https://github.com/Devolutions/devolutions-gateway/issues/1549)) ([0d5239ba1f](https://github.com/Devolutions/devolutions-gateway/commit/0d5239ba1f5f3da3dfa085b89beaea2b12e453bf)) ([DGW-317](https://devolutions.atlassian.net/browse/DGW-317)) 

  Update ceviche to 0.7.0 which improves systemd integration.
  
  Here is the new strategy:
  
  - **pkg-config detection**: We query `pkg-config --variable=systemdsystemunitdir systemd`
  to get the distribution's preferred location. This works on most modern
  systems that have systemd development packages installed.
  
  - **Fallback probing**: If pkg-config is unavailable or doesn't return a
  result, we probe common directories in order:
  
    - `/usr/lib/systemd/system`
    - `/lib/systemd/system`
  
  This fixes installation issues on RHEL-based distributions where systemd
  units are located in /usr/lib/systemd/system instead of /lib/systemd/system.

## 2025.3.2 (2025-10-01)

### Features

- _dgw_: support jet_reuse claim in JREC tokens ([#1524](https://github.com/Devolutions/devolutions-gateway/issues/1524)) ([8fbb6ef456](https://github.com/Devolutions/devolutions-gateway/commit/8fbb6ef456d75a50c8614b3bda8612a275c59fb5)) ([DGW-309](https://devolutions.atlassian.net/browse/DGW-309)) 

### Improvements

- _jetsocat_: add coloring control for log output ([#1515](https://github.com/Devolutions/devolutions-gateway/issues/1515)) ([58b1d56945](https://github.com/Devolutions/devolutions-gateway/commit/58b1d56945f1b2b0c41abb20dadacea29ebc65ae)) 

  Add --color flag with support for 'always', 'never', and 'auto' modes.
  Respects standard environment variables (NO_COLOR, FORCE_COLOR, TERM).

- _jetsocat_: improve optional flag handling and error reporting ([#1512](https://github.com/Devolutions/devolutions-gateway/issues/1512)) ([bf9069d18a](https://github.com/Devolutions/devolutions-gateway/commit/bf9069d18a5691a52825470f4a639f2ee4ad43da)) 

  Improves the handling of optional command-line flags in jetsocat by
  replacing direct flag access with proper error handling: missing
  optional flags are handled gracefully while invalid flag values still
  produce clear error messages.

- _dgw_: cleaner log message for listener init ([#1521](https://github.com/Devolutions/devolutions-gateway/issues/1521)) ([7e2730cb32](https://github.com/Devolutions/devolutions-gateway/commit/7e2730cb32145807551847883359da5630c73e4d)) 

- _dgw_: split TlsVerifyStrict warning for absent and false ([#1520](https://github.com/Devolutions/devolutions-gateway/issues/1520)) ([a7f3f20f0a](https://github.com/Devolutions/devolutions-gateway/commit/a7f3f20f0a13528ed755c912194431ba20427823)) 

- _dgw_: retrial logic when binding the listeners ([#1525](https://github.com/Devolutions/devolutions-gateway/issues/1525)) ([aba955264f](https://github.com/Devolutions/devolutions-gateway/commit/aba955264fa17e8a8aecde07cc80efd5f95f75ed)) ([DGW-310](https://devolutions.atlassian.net/browse/DGW-310)) 

  The listener binding will be reattempted a set amount of time when a
  transient error is hit, such as "address already in use".

### Bug Fixes

- _jetsocat_: resolve channel open to start tight race condition ([#1511](https://github.com/Devolutions/devolutions-gateway/issues/1511)) ([7eb873b273](https://github.com/Devolutions/devolutions-gateway/commit/7eb873b273a08f4fe279287b4a5ccd2dc6fdfc41)) ([ARC-323](https://devolutions.atlassian.net/browse/ARC-323)) 

- _webapp_: VNC connect for "None" authentication ([#1518](https://github.com/Devolutions/devolutions-gateway/issues/1518)) ([d720cc4e6b](https://github.com/Devolutions/devolutions-gateway/commit/d720cc4e6b31d0cdc56a4e54b714953a8a30f82d))

- _jetsocat_: make the MCP proxy non-intrusive ([#1514](https://github.com/Devolutions/devolutions-gateway/issues/1514)) ([3701bd5852](https://github.com/Devolutions/devolutions-gateway/commit/3701bd58523efdf3ac37188b3059eea0e27dc0e2)) ([DGW-308](https://devolutions.atlassian.net/browse/DGW-308)) 

  The MCP proxy was previously handling the initialize request itself and
  returning a response instead of forwarding it to the target MCP server.
  It also intercepted `notifications/initialized` and `logging/setLevel`
  without passing them through.

  Additionally, any unknown methods were being answered with an error
  response, even though the actual server might support them.

  This change forwards all requests and notifications directly to the
  server to ensure correct behavior and compatibility.

## 2025.3.1 (2025-9-13)

### Bug Fixes

- _jetsocat_: missing newline after MCP proxy JSON-RPC responses ([#1507](https://github.com/Devolutions/devolutions-gateway/issues/1507)) ([702cf76acc](https://github.com/Devolutions/devolutions-gateway/commit/702cf76acc40a6561f708fce54d313dd7c712620)) 

## 2025.3.0 (2025-9-12)

### Security

- _dgw_: emit syslogs and Windows events for important events ([#1491](https://github.com/Devolutions/devolutions-gateway/issues/1491)) ([15321b89bb](https://github.com/Devolutions/devolutions-gateway/commit/15321b89bbf315cecb8b82f78a4e483285b73128)) ([DGW-63](https://devolutions.atlassian.net/browse/DGW-63)) 

  Easier auditability of Devolutions Gateway service by emitting system-wide logs.

### Features

- _webapp_: implement MVP for self-contained session URLs ([#1433](https://github.com/Devolutions/devolutions-gateway/issues/1433)) ([9f5d4d190f](https://github.com/Devolutions/devolutions-gateway/commit/9f5d4d190fceb75bb99bf181d5f7eeed6c28f1c6)) 

  Introduced support for launching sessions directly from specially crafted URLs.
  These URLs include all necessary information to immediately initialize and
  (optionally) auto-connect a session upon opening.
  
  New query parameters:
  
  - `config`: Encoded session configuration data
  - `autoconnect`: If set to `true`, the session starts automatically
  - `protocol`: Specifies the protocol to use (currently only `rdp` is supported)

- _webapp_: support clipboard for SSH and Telnet clients ([#1437](https://github.com/Devolutions/devolutions-gateway/issues/1437)) ([5a5c065d1e](https://github.com/Devolutions/devolutions-gateway/commit/5a5c065d1ee990324bccc04449562418d14035ac)) ([ARC-266](https://devolutions.atlassian.net/browse/ARC-266)) 

- _dgw_: (Unstable) basic network monitoring ([#1446](https://github.com/Devolutions/devolutions-gateway/issues/1446)) ([d135342682](https://github.com/Devolutions/devolutions-gateway/commit/d135342682e3c02f9c26c050259cd013cf9a0b36)) ([DGW-302](https://devolutions.atlassian.net/browse/DGW-302)) 

  Introduces an endpoint monitor that checks the uptime of a list of hosts
  provided through a remotely-submitted configuration file. The monitor
  results are saved to a temporary in-memory buffer and can be fetched by
  means of a REST endpoint.
  
  The monitor system is structured as an agent, meant to be driven by a
  third party (for example our DVLS), so the configuration is ephemeral, and
  monitor results are deleted from the buffer after being fetched.
  Gateway is not itself the source of truth for the monitor configuration,
  and it does not persist the log entries.
  
  Two authenticated endpoints are introduced:
  
  - `POST /jet/net/monitor/config`
  - `POST /jet/net/monitor/log/drain`

- _webapp_: add fallback screen for unsupported browsers ([#1461](https://github.com/Devolutions/devolutions-gateway/issues/1461)) ([61ac8a2003](https://github.com/Devolutions/devolutions-gateway/commit/61ac8a20036b1ed87a03399fa0087908afc09e02)) 

- _dgw_: keep records of traffic transferred via JMUX tunnels ([#1466](https://github.com/Devolutions/devolutions-gateway/issues/1466)) ([d23c29c9fa](https://github.com/Devolutions/devolutions-gateway/commit/d23c29c9fa799ce877a6ced6851f740a7af0f0fc)) ([DGW-270](https://devolutions.atlassian.net/browse/DGW-270)) 

- _dgw_: implement traffic audit claim/ack HTTP endpoints ([#1468](https://github.com/Devolutions/devolutions-gateway/issues/1468)) ([2328ba5fea](https://github.com/Devolutions/devolutions-gateway/commit/2328ba5feae050bad31409009c6a033551265cea)) ([DGW-271](https://devolutions.atlassian.net/browse/DGW-271)) 

  Add two new endpoints for external traffic audit integration:
  
  - `POST /jet/traffic/claim` - Claim events with lease-based locking
  - `POST /jet/traffic/ack` - Acknowledge processed events

- _agent-installer_: rename the session feature and make it available by default ([127dd773c6](https://github.com/Devolutions/devolutions-gateway/commit/127dd773c61757bc26dae8ee7005aca57423eb4f)) 

- _agent_: minimalist "About" window for tray icon ([#1471](https://github.com/Devolutions/devolutions-gateway/issues/1471)) ([a43bd6609e](https://github.com/Devolutions/devolutions-gateway/commit/a43bd6609e25196e065b1c898680314e10a0e539)) 

- _jetsocat_: MCP proxy ([#1478](https://github.com/Devolutions/devolutions-gateway/issues/1478)) ([3eadd1ddfb](https://github.com/Devolutions/devolutions-gateway/commit/3eadd1ddfb2f9540d9e17bd598f27ef6b5668f9f)) 

  Example usage:
  
  ```shell
  echo '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' | jetsocat mcp-proxy - https://learn.microsoft.com/api/mcp
  ```

- _jetsocat_: add "jmux" alias for jmux-proxy command ([#1486](https://github.com/Devolutions/devolutions-gateway/issues/1486)) ([76c9cde1c9](https://github.com/Devolutions/devolutions-gateway/commit/76c9cde1c96286415924efac0ea3326a9c25ca31)) 

- _jetsocat_: expand simple pipe names ([#1485](https://github.com/Devolutions/devolutions-gateway/issues/1485)) ([abe9972186](https://github.com/Devolutions/devolutions-gateway/commit/abe99721860fadc8c06599e7fd88f0f948aaeef8)) 

  Add automatic path expansion for `np://` and `np-listen://` schemes:
  - Windows: simple names expand to `./pipe/<NAME>`
  - Unix: simple names expand to `/tmp/<NAME>`

- _webapp_: granular JPEG Quality option instead of explicit `TightLow` and `TightHigh` pseudo-encodings ([#1488](https://github.com/Devolutions/devolutions-gateway/issues/1488)) ([7cb9fd2a8d](https://github.com/Devolutions/devolutions-gateway/commit/7cb9fd2a8d737d4c7733cae37e8cd6f98a509c0a)) 

- _webapp_: add color format selector for VNC session ([#1475](https://github.com/Devolutions/devolutions-gateway/issues/1475)) ([9ddf10c24f](https://github.com/Devolutions/devolutions-gateway/commit/9ddf10c24fcb49a1c8aba899b912dd07e61dc54d)) 

  Allow the user to tune the session quality more deeply
  (e.g, lower image quality if the network is slow).

- _agent_: in RDP extension, add PowerShell server mode support ([b626323386](https://github.com/Devolutions/devolutions-gateway/commit/b626323386044bf98a2d84b56c591da539216795)) ([#1498](https://github.com/Devolutions/devolutions-gateway/pull/1498)) ([ARC-383](https://devolutions.atlassian.net/browse/ARC-383))

### Improvements

- Improve container image for Azure Web App usage ([ba8c4c218d](https://github.com/Devolutions/devolutions-gateway/commit/ba8c4c218df0d1d0ca4c42215df685b16c33e155)) 

- _webapp_: improved error handling in remote desktop clients ([#1456](https://github.com/Devolutions/devolutions-gateway/issues/1456)) ([c6dcb1666d](https://github.com/Devolutions/devolutions-gateway/commit/c6dcb1666d221978c76a6deb1fbce5cdc0a69ff6)) 

- _webapp_: [**breaking**] add manual clipboard mode for RDP, VNC and ARD ([#1459](https://github.com/Devolutions/devolutions-gateway/issues/1459)) ([b4e231f853](https://github.com/Devolutions/devolutions-gateway/commit/b4e231f853863488ec5d2da2d2d1f6b8fea70623)) 

  The original auto clipboard mode, can now be enabled/disabled in the connection form.
  It's available only for browsers based on _Blink_ engine (e.g.: Chrome).
  
  For others, auto clipboard mode is always disabled.
  
  When disabled, two new buttons are showed in the toolbar: _Save Clipboard_ and _Send Clipboard_.
  These buttons allow the user to manually send the content of the client host clipboard, or receive from
  the server clipboard.
  
  Note that Firefox used to have a partially working autoclipboard mode, but it was
  completely removed because the cases where it failed were confusing more than helpful.
  The auto clipboard mode is the most convenient, but the manual clipboard mode
  has a predictable behavior on all platforms.

- _webapp_: improve clipboard interaction for outdated versions of the Firefox browser ([#1464](https://github.com/Devolutions/devolutions-gateway/issues/1464)) ([0c547d4596](https://github.com/Devolutions/devolutions-gateway/commit/0c547d4596f5f518fe1a2c73bd68a02c03a1687b)) 

- _webapp_: disable clipboard in non-secure context ([#1467](https://github.com/Devolutions/devolutions-gateway/issues/1467)) ([9111ff85a1](https://github.com/Devolutions/devolutions-gateway/commit/9111ff85a17b3375a56a1e22a31450aaab08a77f)) 

### Bug Fixes

- _webapp_: incorrect user domain parsing for UPN format ([#1431](https://github.com/Devolutions/devolutions-gateway/issues/1431)) ([0638e665c9](https://github.com/Devolutions/devolutions-gateway/commit/0638e665c9e4a0d47950baced8296a13177765e9)) ([DGW-297](https://devolutions.atlassian.net/browse/DGW-297)) 

  Fix username parsing logic to correctly handle UPN and down-level
  formats.
  Only splits `DOMAIN\user` format; preserves `user@domain.com` as-is.

- _agent_: change PowerShell exec session run params ([#1474](https://github.com/Devolutions/devolutions-gateway/issues/1474)) ([ef0465d1fa](https://github.com/Devolutions/devolutions-gateway/commit/ef0465d1fabed53becce3d91a861ffbc3e4b6faa)) 

- _agent_: remove command echo for batch(cmd) execution ([f461a6ddf1](https://github.com/Devolutions/devolutions-gateway/commit/f461a6ddf13167844bc5bcfa015555cb8b05d414)) 

- _agent_: hide console window for exec sessions with IO redirection ([bb50b6ab05](https://github.com/Devolutions/devolutions-gateway/commit/bb50b6ab05ce4ff2d31715dad09640586b82cfc3)) 

- _agent_: suppress ANSI escape codes in pwsh output ([fa67ff1e27](https://github.com/Devolutions/devolutions-gateway/commit/fa67ff1e276678d583351f08fbbe8843d8c0de12)) 

- _player_: add autoplay attribute to WebM video player ([#1487](https://github.com/Devolutions/devolutions-gateway/issues/1487)) ([0fac6ddc81](https://github.com/Devolutions/devolutions-gateway/commit/0fac6ddc8187572c34f5fee6b32eca6babb29ffd)) 

  Fixes issue where recordings were not auto-starting when embedded in
  iframes
  
  DGW-296

### Build

- _agent-installer_: add tun2socks.exe and wintun.dll to Devolutions Agent package ([#1457](https://github.com/Devolutions/devolutions-gateway/issues/1457)) ([e6f335c970](https://github.com/Devolutions/devolutions-gateway/commit/e6f335c97052b122cea6dedbb703bb1a5a0dbd6e)) 

- _jetsocat,dgw_: optimize binary size ([#1489](https://github.com/Devolutions/devolutions-gateway/issues/1489)) ([8ad7ea0e96](https://github.com/Devolutions/devolutions-gateway/commit/8ad7ea0e96b11fe8a61266841cfe4fbdc4ac8c08)) 

## 2025.2.3 (2025-07-11)

### Features

- _dgw_: write startup failures into boot.stacktrace file ([#1416](https://github.com/Devolutions/devolutions-gateway/issues/1416)) ([78028a6e60](https://github.com/Devolutions/devolutions-gateway/commit/78028a6e602c94f5b563f97f78b0d9cd13be677b)) ([DGW-292](https://devolutions.atlassian.net/browse/DGW-292)) 

  This will make troubleshooting configuration errors much more easier.

- _dgw_: new TlsVerifyStrict option ([#1415](https://github.com/Devolutions/devolutions-gateway/issues/1415)) ([257d941dd1](https://github.com/Devolutions/devolutions-gateway/commit/257d941dd16fd291b4ccdf8a2e5468042ac4b9f7)) ([DGW-293](https://devolutions.atlassian.net/browse/DGW-293)) 

  This adds a `TlsVerifyStrict` option for controlling the new stricter
  checks on TLS certificates.
  
  When enabled (`true`), the client performs additional checks on the
  server certificate, including:
  
  - Ensuring the presence of the **Subject Alternative Name (SAN)**
    extension.
  - Verifying that the **Extended Key Usage (EKU)** extension includes
    `serverAuth`.
  
  Certificates that do not meet these requirements are increasingly
  rejected by modern clients (e.g., Chrome, macOS). Therefore, we strongly
  recommend using certificates that comply with these standards.
  
  The default configuration for fresh installs will include the
  `TlsVerifyStrict` key set to `true`.

- _dgw,agent_: display config file path during initialization ([#1421](https://github.com/Devolutions/devolutions-gateway/issues/1421)) ([a185df7844](https://github.com/Devolutions/devolutions-gateway/commit/a185df7844c527e54610ec1e549cf051dad770a9)) 

  Output the full path to the configuration file when initializing the
  configuration for both Devolutions Gateway and Devolutions Agent. This
  simplifies debugging and setup verification.

- _dgw_: auto-detect proxy setup when performing HTTP requests ([#1422](https://github.com/Devolutions/devolutions-gateway/issues/1422)) ([b380feffe6](https://github.com/Devolutions/devolutions-gateway/commit/b380feffe6a1b25d37fa7d1db9da54a7439023a6)) 

  Look in environment variables to set HTTP, HTTPS or SOCKS proxies.

- _agent_: auto-detect proxy setup when fetching productinfo.htm ([#1420](https://github.com/Devolutions/devolutions-gateway/issues/1420)) ([9f89c4c15c](https://github.com/Devolutions/devolutions-gateway/commit/9f89c4c15c09f7e8701ecc579bfcc9b0e1624fdb)) ([DGW-291](https://devolutions.atlassian.net/browse/DGW-291)) 

  Look in environment variables to set HTTP, HTTPS or SOCKS proxies.

### Bug Fixes

- _pedm_: don't error on profile selection if no assignments ([#1398](https://github.com/Devolutions/devolutions-gateway/issues/1398)) ([abe9f7c693](https://github.com/Devolutions/devolutions-gateway/commit/abe9f7c6934baea008cfbc7b6579efcedd57e179)) 

  If a user has never had a profile assigned, there will be no record of
  them in the `user` table.
  
  However, if they try to select a profile, an error is returned. It's
  better to catch this scenario upfront and just return an empty profile
  selection and list.

- _webapp_: fullscreen handling for ARD web client ([#1406](https://github.com/Devolutions/devolutions-gateway/issues/1406)) ([30b6941406](https://github.com/Devolutions/devolutions-gateway/commit/30b6941406773c4a381641511e1f0fcaea663866)) 

- _webapp_: fix enter fullscreen button during a running session ([#1408](https://github.com/Devolutions/devolutions-gateway/issues/1408)) ([4295a41919](https://github.com/Devolutions/devolutions-gateway/commit/4295a419190fcb6f002ed27af6509ee0c61cdc47)) 

- _pedm_: add additional context to virtual account code paths ([#1409](https://github.com/Devolutions/devolutions-gateway/issues/1409)) ([63a0d8c8c9](https://github.com/Devolutions/devolutions-gateway/commit/63a0d8c8c9cb26478ef4fa010022034e69accc58)) 

  Some users are experiencing an error with the virtual account elevator.
  This adds additional context to the virtual account elevator code paths.

- _dgw_: set default value of TlsVerifyStrict to false ([#1419](https://github.com/Devolutions/devolutions-gateway/issues/1419)) ([528cada242](https://github.com/Devolutions/devolutions-gateway/commit/528cada242f611657633a73a7cbc1e1a7a219b1e)) 

  Previously, strict TLS verification was performed even when the
  TlsVerifyStrict key was absent from the configuration file.
  
  From now on, if this key is missing, it will default to
  "TlsVerifyStrict": false.
  
  This change ensures that existing users who are currently using improper
  certificates will not be affected. At the same time, newly generated
  configuration files will continue to include "TlsVerifyStrict": true by
  default, encouraging using proper certificates from the start.
  
  New users can still opt out of strict verification by explicitly setting
  the value to false or removing the key entirely if they are willing to
  accept potential compatibility issues with some clients, such as Chrome
  or macOS.
  
  A warning will be logged if the option is disabled as it may hide latent
  issues.
  Hopefully, this lead the user to enable the option, and fix the
  underlying certificate issue if necessary.

- _webapp_: fix an issue in the VNC client where display scaling was not correctly
  updated after a server-initiated resize.

- _webapp_: fix excessive scroll speed in VNC client.

- _webapp_: fix clipboard monitoring treats clipboard updates from the server as
  local clipboard updates.

- _webapp_: fix the error when `navigator.clipboard.write` was called when the
  browser window was not focused.

## 2025.2.2 (2025-06-27)

### Features

- _webapp_: support dynamic resizing for RDP and VNC sessions ([#1389](https://github.com/Devolutions/devolutions-gateway/issues/1389)) ([aa03b65645](https://github.com/Devolutions/devolutions-gateway/commit/aa03b656459cc31d642f2cf9b42a8a20df227070)) 

- _webapp_: update RDP and VNC web clients ([#1393](https://github.com/Devolutions/devolutions-gateway/issues/1393)) ([79870495da](https://github.com/Devolutions/devolutions-gateway/commit/79870495da8a399b8c673c027ad26d5b9af26ddf)) 

  - Prevent undesirable scrolling when the canvas is focused.
  - Fix a typo.
  - Fix keyboard input for Firefox.
  - Hide slider in fullscreen mode.
  - Fix a bug in VNC client where ZLIB encoding was not disabled even when
    unchecked from the list.

### Bug Fixes

- _webapp_: incorrect desktop size when a predefined resolution is selected ([#1383](https://github.com/Devolutions/devolutions-gateway/issues/1383)) ([4225fda033](https://github.com/Devolutions/devolutions-gateway/commit/4225fda03307e178cd0a77911975b7bb50f6835c)) 

- _dgw_: [**breaking**] clean up /jet/net/config route ([#1387](https://github.com/Devolutions/devolutions-gateway/issues/1387)) ([d596e90558](https://github.com/Devolutions/devolutions-gateway/commit/d596e90558358fc6b4ec7278e01f1de8c820aa4e)) ([DGW-287](https://devolutions.atlassian.net/browse/DGW-287)) 

  The JSON output of the `/jet/net/config` route is changed to be more
  convenient in the consumer code.
  
  Previous output example:
  ```
  [
    {
      "name": "vboxnet0",
      "addresses": [
        {
          "V4": {
            "ip": "192.168.56.1",
            "broadcast": "192.168.56.255",
            "netmask": "255.255.255.0"
          }
        },
        {
          "V6": {
            "ip": "fe80::800:27ff:fe00:0",
            "netmask": "ffff:ffff:ffff:ffff::"
          }
        }
      ],
      "mac_addr": "0a:00:27:00:00:00",
      "index": 4
    }
  ]
  ```
  
  New output example:
  
  ```
  {
    "vboxnet0": [
      {
        "family": "IPv4",
        "address": "192.168.56.1",
        "broadcast": "192.168.56.255",
        "netmask": "255.255.255.0",
        "mac": "0a:00:27:00:00:00"
      },
      {
        "family": "IPv6",
        "address": "fe80::800:27ff:fe00:0",
        "netmask": "ffff:ffff:ffff:ffff::",
        "mac": "0a:00:27:00:00:00"
      }
    ]
  }
  ```

- _webapp_: change toolbar activation height ([#1390](https://github.com/Devolutions/devolutions-gateway/issues/1390)) ([882e7571c0](https://github.com/Devolutions/devolutions-gateway/commit/882e7571c03c4036c79cbaec89f37db1562868cd)) 

  When in fullscreen mode, the session toolbar was not appearing
  when the cursor was moved to the top of the screen.

- _dgw_: [**breaking**] fail-fast on improper certificate for TLS ([#1391](https://github.com/Devolutions/devolutions-gateway/issues/1391)) ([aca08f0aba](https://github.com/Devolutions/devolutions-gateway/commit/aca08f0aba1e637ac6c2b791941a95d2cbfb0402)) ([DGW-286](https://devolutions.atlassian.net/browse/DGW-286)) 

  Certificates missing the auth extended key usage, or missing a subject
  alternative name are now rejected:
  
  - immediately fail on startup for certificates from filesystem, and
  - fail on certificate resolution for system certificate store.

- _dgw_: crash when using default port HTTP internal URL ([#1392](https://github.com/Devolutions/devolutions-gateway/issues/1392)) ([71080c0547](https://github.com/Devolutions/devolutions-gateway/commit/71080c054706ce07daab5ee363db93dadac64541)) ([DGW-288](https://devolutions.atlassian.net/browse/DGW-288)) 

  The listener task was crashing when the default port for HTTP (80) or HTTPS (443)
  was used in the internal URL of the HTTP listener.

## 2025.2.1 (2025-06-11)

### Features

- _webapp_: allow dynamically adjust wheel_speed_factor for VNC and ARD sessions ([#1369](https://github.com/Devolutions/devolutions-gateway/issues/1369)) ([58536dba69](https://github.com/Devolutions/devolutions-gateway/commit/58536dba69d4b181dd270112754c77fa64d347cd))

  The wheel speed factor setting is moved to the toolbar.

- _dgw_: allow session tokens to be reused in a limited way ([b3415c2bcc](https://github.com/Devolutions/devolutions-gateway/commit/b3415c2bcc425cb3ce98ce17b93e4ebe9c72069f)) ([DGW-238](https://devolutions.atlassian.net/browse/DGW-238))

  Add support a configurable reconnection window, allowing token reuse for
  reconnections after disconnection within a defined period. This feature
  will enable more robust handling of temporary disconnections, minimizing
  session disruptions.
  
  The token can be reused under three conditions:
  
  - The associated session was not killed.
  - The reconnection window since last disconnection is not exceeded.
  - The number of connections during the reconnection window does not
    exceed 10 (hardcoded value).
  
  For the last point, this is the maximum number of reconnections allowed
  during the reconnection window. If the reconnection window (e.g.:
  30 seconds) is over while the connection is still alive, the counter
  is reset, and it’s possible to reconnect up to 10 times again. This
  prevents brute force attacks in the situation where the token is stolen,
  although that is tricky to exploit in the first place.

- _dgw_: support port wildcards for JMUX sessions ([#1377](https://github.com/Devolutions/devolutions-gateway/issues/1377)) ([922792ea07](https://github.com/Devolutions/devolutions-gateway/commit/922792ea07893617b849a5de0b080e7db9eb818b)) ([DGW-243](https://devolutions.atlassian.net/browse/DGW-243))

  When the port is set to 0, we do not add a `FilteringRule::Port`, and
  when the the host is also set to * (i.e.: `*:0`), insert
  `FilteringRule::Allow` to allow anything.

### Bug Fixes

- _dgw_: fix terminal recording player CSS issue ([#1374](https://github.com/Devolutions/devolutions-gateway/issues/1374)) ([917bb48d44](https://github.com/Devolutions/devolutions-gateway/commit/917bb48d444e80d77b03396f205913910fe2de15)) ([DGW-280](https://devolutions.atlassian.net/browse/DGW-280))

## 2025.2.0 (2025-06-04)

### Features

- _webapp_: add `wheel_speed_factor` setting to a VNC and ARD connection forms ([#1362](https://github.com/Devolutions/devolutions-gateway/issues/1362)) ([e6be3d02eb](https://github.com/Devolutions/devolutions-gateway/commit/e6be3d02eb0c470e766e6600d2822ece63b77ec1)) 

- _dgw_: emit a warning alert when TLS is not configured and credentials are pushed ([5a6ecd944b](https://github.com/Devolutions/devolutions-gateway/commit/5a6ecd944baa2c0c2921f9978dfc22c3e7598812)) 

  For instance, proxy-based credentials injection for RDP requires a TLS
  certificate and private key to be configured.

- _dgw_: proxy-based credential injection for RDP ([033206eb90](https://github.com/Devolutions/devolutions-gateway/commit/033206eb9097bbe98033f622b40a127296b20699)) ([ARC-277](https://devolutions.atlassian.net/browse/ARC-277)) 

### Bug Fixes

- _pedm_: fix flawed expand_environment function ([#1366](https://github.com/Devolutions/devolutions-gateway/issues/1366)) ([476b885199](https://github.com/Devolutions/devolutions-gateway/commit/476b885199772c845433f1a717fdf483db948183)) 

- _webapp_: typo in resolution quality control ([#1364](https://github.com/Devolutions/devolutions-gateway/issues/1364)) ([5b7bbbeff3](https://github.com/Devolutions/devolutions-gateway/commit/5b7bbbeff39c7e5a2c1ae3bf379a3901568700a1)) ([DGW-272](https://devolutions.atlassian.net/browse/DGW-272)) 

- _dgw_: [**breaking**] drop the prx_usr, prx_pwd, dst_usr and dst_pwd claims ([#1370](https://github.com/Devolutions/devolutions-gateway/issues/1370)) ([ba1feedc9f](https://github.com/Devolutions/devolutions-gateway/commit/ba1feedc9f5deecd30d4c112e0ce814fba133d65)) 

  The favored approach when pushing credentials is now to use the
  preflight route.

## 2025.1.6 (2025-05-23)

### Bug Fixes

- _agent_: [**breaking**] Major breaking change in the *experimental* **PEDM module**.

  The PEDM module is planned to be released officially in the 2025.2.0 release, but for simplicity we are releasing
  a 2025.1.6 version that will be compatible with RDM 2025.2 so it’s possible for the users to update or install the
  agent before updating the rest of the products to 2025.2.

  If you installed the experimental PEDM module prior to 2025.1.5, you must:

  - Uninstall the current version
  - Run the following PowerShell script as **administrator**.
  - Install 2025.1.6 or newer.

  ```pwsh
  $CurrentUser = "$Env:USERDOMAIN\$Env:USERNAME"
  $Path = "$Env:ProgramData\Devolutions\Agent\pedm"

  if (-Not (Test-Path $Path)) {
      Write-Error "Path does not exist ($Path)"
      exit 1
  }

  Write-Output "Taking ownership of $Path"
  takeown /F "$Path" /R /D Y | Out-Null
  Write-Output "Granting full control to $CurrentUser"
  $Args = "`"$Path`" /grant:r `"$CurrentUser`:F`" /T /C"
  Start-Process icacls -ArgumentList $Args -NoNewWindow -Wait
  Write-Output "Deleting $Path"
  Remove-Item -LiteralPath $Path -Recurse -Force
  ```

## 2025.1.5 (2025-05-15)

### Features

- _dgw_: cross-file seeking for recording player ([#1271](https://github.com/Devolutions/devolutions-gateway/issues/1271)) ([fbac3d29ce](https://github.com/Devolutions/devolutions-gateway/commit/fbac3d29ce0e37af9ccfc8765bb7c00bf7ca4b0d)) ([DGW-216](https://devolutions.atlassian.net/browse/DGW-216)) 

  Introduces support for seemless playback of multi-files recording playback.

- _dgw_: preflight API ([#1279](https://github.com/Devolutions/devolutions-gateway/issues/1279)) ([8d4f7376d5](https://github.com/Devolutions/devolutions-gateway/commit/8d4f7376d516075450886d17c8abef7cd40adcbb)) ([DGW-245](https://devolutions.atlassian.net/browse/DGW-245)) 

  Possible operations:
  
  - `get-version`: returns the version of the service.
  - `get-agent-version`: returns the version of the agent, if available.
  - `get-running-session-count`: returns the number of active sessions.
  - `get-recording-storage-health`: returns information about the remaining disk space available for recordings, etc.
  - `provision-token`: caches the token on the proxy side for later use.
  - `provision-credentials`: associates a username/password with a token for proxy-side credential injection.
  - `resolve-host`: DNS resolution of a hostname.
  
  Possible results:
  
  - `version`: the version of the service.
  - `agent-version`: the version of the side-by-side installed agent, if applicable.
  - `running-session-count`: the number of running sessions.
  - `recording-storage-health`: various information regarding recording storage health.
  - `resolved-host`: the IP addresses resolved for the hostname.
  - `ack`: acknowledge a given operation was performed with success. 
  - `alert`: alert message for errors and other information.

- _dgw_: extend net scanner capabilities ([#1303](https://github.com/Devolutions/devolutions-gateway/issues/1303)) ([7518a4ea20](https://github.com/Devolutions/devolutions-gateway/commit/7518a4ea2050ce62bca7908dea6a4558a8ee4672)) 

- _dgw_: stabilize /jet/net/config ([#1311](https://github.com/Devolutions/devolutions-gateway/issues/1311)) ([36a034ae51](https://github.com/Devolutions/devolutions-gateway/commit/36a034ae51bee7df2d31a563e8c6af646516aca8)) 

- _webapp_: integrate the newer RDP and VNC packages ([#1329](https://github.com/Devolutions/devolutions-gateway/issues/1329)) ([79b09a62f6](https://github.com/Devolutions/devolutions-gateway/commit/79b09a62f66fffe64ec76cb7e278137ef61d789c)) 

  New version of the remote desktop web clients.
  
  New settings are exposed for VNC, ARD and RDP.
  - VNC-specific settings:  Enabled Encodings (it’s possible to specify
    in a fine-grained manner which codecs are enabled or not),
    Enable/disable cursor pseudo-encoding, etc.
  - ARD-specific settings: Resolutions Quality and Quality Mode settings.
  - RDP-specific: toggle for Unicode mode.

- _webapp_: option for enabling/disabling display control in RDP web client ([#1333](https://github.com/Devolutions/devolutions-gateway/issues/1333)) ([b056ddf5d1](https://github.com/Devolutions/devolutions-gateway/commit/b056ddf5d166d943820fd83e61a84dea0df35325)) 

- _dgw_: improve system store certificate selection ([#1341](https://github.com/Devolutions/devolutions-gateway/issues/1341)) ([d8b2fdf4fd](https://github.com/Devolutions/devolutions-gateway/commit/d8b2fdf4fde7fcd8dc7f44aa453d6d4b1dc66388)) ([DGW-262](https://devolutions.atlassian.net/browse/DGW-262)) 

  The selection is now discriminating based on the extended key usage and
  the not valid before date.
  
  - Discriminate based on the extended key usage: certificate is ignored
  when the "Server Authentication" (1.3.6.1.5.5.7.3.1) key usage is not
  specified.
  - Discriminate based on the "not valid before" date: certificates not
  yet valid are ignored.
  - Added generous logging to observe the selection process in details.

### Bug Fixes

- _installer_: resolve potential null reference installing PEDM shell extension ([#1278](https://github.com/Devolutions/devolutions-gateway/issues/1278)) ([d36978e63b](https://github.com/Devolutions/devolutions-gateway/commit/d36978e63b5f3af2f86135b51e4a06fb349c799d)) 

  The top-level file extension keys may not all exist (in the case of QA,
  `HKEY_CLASSES_ROOT\\.ps1` was not present). Although we check for an
  empty default _value_, we don't check for the presence of the top-level
  key which could cause a null-reference exception and force the installer
  to roll back.

- _dgw_: properly order system certificates ([#1285](https://github.com/Devolutions/devolutions-gateway/issues/1285)) ([1925990f10](https://github.com/Devolutions/devolutions-gateway/commit/1925990f1019615d5a3fd0e21cbd21fd66cbf5a3)) ([DGW-261](https://devolutions.atlassian.net/browse/DGW-261)) 

  We used the wrong key for sorting the certificates. It should have been
  "valid_not_after" instead of "valid_not_before".

### Performance

- _dgw_: caching of system store certificates ([#1339](https://github.com/Devolutions/devolutions-gateway/issues/1339)) ([4b15a9cf6a](https://github.com/Devolutions/devolutions-gateway/commit/4b15a9cf6a3d5aa9dde5044dba6413157caaa633)) ([DGW-266](https://devolutions.atlassian.net/browse/DGW-266)) 

  Basic caching is implemented for certificates fetched from the system
  store reducing considerably the number of system calls.
  
  The lifetime is 45 seconds, so the certificate is still refreshed on a
  regular basis.

## 2025.1.4 (2025-03-18)

### Features

- _dgw_: add --config-path command-line option ([#1268](https://github.com/Devolutions/devolutions-gateway/issues/1268)) ([3bcff86239](https://github.com/Devolutions/devolutions-gateway/commit/3bcff862395594f9606cdc4a0fc2fe3dcd36ead2)) ([ARC-307](https://devolutions.atlassian.net/browse/ARC-307)) 

### Bug Fixes

- _dgw_: improve debug logs for recording path canonicalization ([#1273](https://github.com/Devolutions/devolutions-gateway/issues/1273)) ([6e74bcc425](https://github.com/Devolutions/devolutions-gateway/commit/6e74bcc4256e5b6c67f798d3835b5277cc245633)) 

  It’s easier to diagnostic why canonicalization failed now.

- _dgw_: reopen the certificate store for each request ([#1274](https://github.com/Devolutions/devolutions-gateway/issues/1274)) ([7c2c042106](https://github.com/Devolutions/devolutions-gateway/commit/7c2c04210693d5630861fae90cd0c20a1fe38a10)) ([DGW-256](https://devolutions.atlassian.net/browse/DGW-256)) 

  When using the system certificate store, we now properly reopen the
  store for each HTTP request, eliminating the need for restarting the
  service when renewing the certificate.

## 2025.1.3 (2025-03-05)

### Bug Fixes

- _agent-installer_: don't fail an uninstall if the shell extension can't be unregistered ([#1249](https://github.com/Devolutions/devolutions-gateway/issues/1249)) ([67bc5dfc01](https://github.com/Devolutions/devolutions-gateway/commit/67bc5dfc01edcde91c4fe1b57350dea8e74ed7f3)) 

  An unexpected error unregistering the PEDM shell extension can cause an
  uninstall to fail; this leads to a bad posture on the user machine.

- _dgw_: fix a bug where shadowing player was sometimes failing with high frame rate ([#1253](https://github.com/Devolutions/devolutions-gateway/issues/1253)) ([e415a674d9](https://github.com/Devolutions/devolutions-gateway/commit/e415a674d9c7c1adc089c420566deff9feb29cf3)) 

- _installer_: ensure NetworkService has proper file permissions ([#1260](https://github.com/Devolutions/devolutions-gateway/issues/1260)) ([956741757e](https://github.com/Devolutions/devolutions-gateway/commit/956741757e51157a0c03021d474164471f1f894b)) 

  We've had sporadic issues where users cannot update the revocation list
  due to a permissions error on the .jrl file (access denied deleting the
  original file).
  
  Likely cause:
  
  - Gateway was installed and created this file(s) at or before version
  2024.1.5
  - In subsequent versions, we switched the service account to
  `NetworkService` and updated the DACL applied to the top-level
  %programdata%\Devolutions\Gateway directory
  - However, files created previously did not retroactively inherit
  `NetworkService`'s new ACL
  - This doesn't matter for most files where `Users` has read and execute
  permission
  - Files that need `Modify` permission won't have it (for example, the
  .jrl and existing log files)
  
  This version:
  
  - Updates the SDDL set on the top-level
  %programdata%\Devolutions\Gateway directory to ensure that
  `NetworkService` can delete subfolders and files
  - Forcibly resets the ACL on files in the program data directory

- _dgw_: fix WebSocket connection hanging at the end of communication ([#1243](https://github.com/Devolutions/devolutions-gateway/issues/1243)) ([a457fdc90c](https://github.com/Devolutions/devolutions-gateway/commit/a457fdc90c22e1bcac65f948ca19f1506166d3b1)) 

  WebSocket close frames were not sent on session termination.
  With this patch, we properly send WebSocket close frames when session terminates.

- _dgw_: fix missing webapp in deb ([#1259](https://github.com/Devolutions/devolutions-gateway/issues/1259)) ([dd4f3d5ed2](https://github.com/Devolutions/devolutions-gateway/commit/dd4f3d5ed2045d86f33c2f51a10d49d35810d700)) 

### Build

- _dgw,agent_: target Ubuntu 18.04 ([#1241](https://github.com/Devolutions/devolutions-gateway/issues/1241)) ([27f12ef910](https://github.com/Devolutions/devolutions-gateway/commit/27f12ef9101f77e7960b75bb9c1e278391899abd)) 

  Properly target ubuntu-18.04, including for the cadeau library which was
  just released with ubuntu-18.04 targeting as well. By targeting
  ubuntu-18.04, we are forward-compatible with ubuntu 20.04, 22.04, 24.04
  but we are also compatible with RHEL8, which uses a version of
  glibc older than ubuntu 20.04.

- _dgw_: don't use libsql default features ([#1254](https://github.com/Devolutions/devolutions-gateway/issues/1254)) ([d05b9a91df](https://github.com/Devolutions/devolutions-gateway/commit/d05b9a91dfda45f88a2a648f03ec6c6330081b8e)) 

## 2025.1.2 (2025-02-20)

### Features

- _agent-installer_: disable restart manager in Agent MSI ([#1214](https://github.com/Devolutions/devolutions-gateway/issues/1214)) ([0177aed842](https://github.com/Devolutions/devolutions-gateway/commit/0177aed842570009d11d902fd2ca52f966e74fc8)) 

  The restart manager is intended to reduce the number of reboots caused by
  locked files. It attempts to shutdown and relaunch executables that are using
  locked files required by the installer. An interactive prompt is shown to the
  user offering a choice between shutdown/restart of the application (as long as
  the application is integrated with the restart manager) or to reboot.

### Bug Fixes

- _dgw_: fix an issue where 'Unknown error' was displayed at the end of recording playback ([#1220](https://github.com/Devolutions/devolutions-gateway/issues/1220)) ([46a551848d](https://github.com/Devolutions/devolutions-gateway/commit/46a551848da5d125b344176e616c610e7ea520af)) 

- _dgw_: fix an issue where recording ended but the streaming task was not terminated ([#1222](https://github.com/Devolutions/devolutions-gateway/issues/1222)) ([404ba8aa11](https://github.com/Devolutions/devolutions-gateway/commit/404ba8aa11a33b3772ee359a76d0c911f84992f3)) 

- _dgw_: revert service name to "devolutions-gateway" on Linux ([#1226](https://github.com/Devolutions/devolutions-gateway/issues/1226)) ([5b4c2160f4](https://github.com/Devolutions/devolutions-gateway/commit/5b4c2160f4ca19c76a1eb9ec3d615604b99d47ed)) 

  The service name was mistakenly renamed to "devolutions-agent" in the previous release.

- _agent-installer_: prevent invalid configuration due to installer sequencing ([#1229](https://github.com/Devolutions/devolutions-gateway/issues/1229)) ([d102dc22fb](https://github.com/Devolutions/devolutions-gateway/commit/d102dc22fb17373f2a3f841032fa9208e016f607)) 

  The PEDM/Session feature toggle was manipulating `agent.json` _after_
  `InstallFiles`.
  
  The action that initializes `agent.json` was not actually added to the custom
  actions, and in any case it was sequenced _before_ `StartServices` (which is
  _after_ `InstallFiles`).

## 2025.1.1 (2025-02-05)

### Bug Fixes

- _agent_: fix downgrade logic for unreleased Devolutions Gateway ([#1207](https://github.com/Devolutions/devolutions-gateway/issues/1207)) ([a978ec6c59](https://github.com/Devolutions/devolutions-gateway/commit/a978ec6c59641a15378fbc4c623283e912f3d32a)) 

  Fix an updater corner case where the user is trying to downgrade to the
  latest specified version in `productinfo.htm` while a newer unreleased
  version is installed locally.

- _dgw_: mute recording player by default to allow autoplay in web browsers ([#1208](https://github.com/Devolutions/devolutions-gateway/issues/1208)) ([1266e8b327](https://github.com/Devolutions/devolutions-gateway/commit/1266e8b32763e14467e9b650856f85084bcb0d08)) 

- _agent-installer_: add experimental tag to PEDM and session features ([#1211](https://github.com/Devolutions/devolutions-gateway/issues/1211)) ([29b2facc61](https://github.com/Devolutions/devolutions-gateway/commit/29b2facc610ca0bd994af8a48f10337781a4205f)) 

## 2025.1.0 (2025-01-29)

### Features

- _dgw_: session shadowing ([#1076](https://github.com/Devolutions/devolutions-gateway/issues/1076)) ([456d057b60](https://github.com/Devolutions/devolutions-gateway/commit/456d057b6040b09a3b727d57d63dd6cd4357e0a7)) ([#1131](https://github.com/Devolutions/devolutions-gateway/issues/1131)) ([ac7988cc51](https://github.com/Devolutions/devolutions-gateway/commit/ac7988cc51762a8a9dccfe20e9f9995208c8efeb)) ([#1148](https://github.com/Devolutions/devolutions-gateway/issues/1148)) ([b68bf85039](https://github.com/Devolutions/devolutions-gateway/commit/b68bf85039aaa2402d006c7e85f30e4ce74fc7e1)) ([#1165](https://github.com/Devolutions/devolutions-gateway/issues/1165)) ([8a52585c30](https://github.com/Devolutions/devolutions-gateway/commit/8a52585c30863993571c81da08753332c862c758)) ([#1188](https://github.com/Devolutions/devolutions-gateway/issues/1188)) ([5539ac6066](https://github.com/Devolutions/devolutions-gateway/commit/5539ac60667245e5e5a5d8a99317e2ff5314f635)) ([#1193](https://github.com/Devolutions/devolutions-gateway/issues/1193)) ([8d7c3d592b](https://github.com/Devolutions/devolutions-gateway/commit/8d7c3d592be7a153f6db9f3d417330c9a66feb22)) ([#1181](https://github.com/Devolutions/devolutions-gateway/issues/1181)) ([8cb4c66fec](https://github.com/Devolutions/devolutions-gateway/commit/8cb4c66fec4981347ae366b882a7e6d514c069ed)) 

- _dgw_: add a replay button on streaming finish ([#1189](https://github.com/Devolutions/devolutions-gateway/issues/1189)) ([3177eae885](https://github.com/Devolutions/devolutions-gateway/commit/3177eae885241c42151fb8348e441511fae25e9e)) 

### Bug Fixes

- _jetsocat_: (also) return one link per certificate ([#1137](https://github.com/Devolutions/devolutions-gateway/issues/1137)) ([68f0523118](https://github.com/Devolutions/devolutions-gateway/commit/68f0523118593285198cff35a3c4edffe6632eaa)) ([DGW-235](https://devolutions.atlassian.net/browse/DGW-235)) 

  Make jetsocat doctor return one link per certificate in addition to
  the chain link.

- _dgw_: improve log quality ([#1190](https://github.com/Devolutions/devolutions-gateway/issues/1190)) ([8b3118a640](https://github.com/Devolutions/devolutions-gateway/commit/8b3118a640a815a0258e35e5db960cd378a3d716)) 

  - Enhance the "Peer failure" log to include the peer address and the
  listener kind (in fact, always TCP).
  - Instead of an ERROR-level trace, log an INFO-level trace when the
  wrong protocol is used on the TCP listener.

- _dgw,jetsocat_: implement WebSocket keep-alive logic ([#1202](https://github.com/Devolutions/devolutions-gateway/issues/1202)) ([22e9e7e73f](https://github.com/Devolutions/devolutions-gateway/commit/22e9e7e73fd572ff676dd10a971f75454f1cd84a)) 

  Our WebSockets are already responding Pong messages to Ping messages,
  but they were never sending Ping messages.

### Build

- _dgw_: correct typo causing missing packager ([#1176](https://github.com/Devolutions/devolutions-gateway/issues/1176)) ([dd17375552](https://github.com/Devolutions/devolutions-gateway/commit/dd17375552f13f97151138fd938514f977b1af35)) 

  The control template expects a variable named `packager` but `package` was passed.

- _dgw_: move libxmf.so to /usr/lib ([#1175](https://github.com/Devolutions/devolutions-gateway/issues/1175)) ([0ed70d21ba](https://github.com/Devolutions/devolutions-gateway/commit/0ed70d21bac2cbf31dcc9dbe5615a8e573b73717)) 

  This moves _libxmf.so_ from `/usr/share/devolutions-gateway` to `/usr/lib/devolutions-gateway`.
  
  According to the [FHS](https://refspecs.linuxfoundation.org/FHS_3.0/fhs/ch04s11.html),
  `/usr/share` is for architecture-independent data files.

- Add RPM for gateway and agent ([#1179](https://github.com/Devolutions/devolutions-gateway/issues/1179)) ([3b8667db83](https://github.com/Devolutions/devolutions-gateway/commit/3b8667db8366702d2033699dd7578efd3f3c1c0e)) 

  This commit adds RPM packages for Gateway and Agent to the release
  assets.
  
  The rpm is generated with fpm, a Linux packaging tool.
  
  The RPM includes all the assets of the corresponding Debian package,
  including the changelog, copyright, maintainer scripts, and
  webapp/libxmf.so for Gateway.
  
  Tested with RHEL 9 (glibc 2.34).

- Add changelogs for Linux packaging ([#1185](https://github.com/Devolutions/devolutions-gateway/issues/1185)) ([fdf2bb1667](https://github.com/Devolutions/devolutions-gateway/commit/fdf2bb166712573da8133535273fadc6cb85f462)) ([DGW-237](https://devolutions.atlassian.net/browse/DGW-237)) 

- Remove unused Linux deps ([#1194](https://github.com/Devolutions/devolutions-gateway/issues/1194)) ([efde6343a0](https://github.com/Devolutions/devolutions-gateway/commit/efde6343a0f6e4996e37d9575c5029f16e5ffc5d)) 

  This removes unused dependencies.
  libc6 on Debian is glibc on RPM-based systems.
  
  libc6 version is bumped to 2.31 as that is the version provided by the
  CI runner generating the build.
  libgcc-s1 dependency is removed as it is a dependency of libc6.
  
  ```
  > ldd devolutions-gateway
    linux-vdso.so.1 (0x000077b2330a9000)
    libgcc_s.so.1 => /lib/x86_64-linux-gnu/libgcc_s.so.1 (0x000077b22f5b1000)
    libm.so.6 => /lib/x86_64-linux-gnu/libm.so.6 (0x000077b22f4c4000)
    libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x000077b22f200000)
    /lib64/ld-linux-x86-64.so.2 (0x000077b2330ab000)
  ```
  
  The ldd output for Agent is identical.

## 2024.3.6 (2024-12-02)

### Features

- _dgw_: persistent job queue for crash resistance ([#1108](https://github.com/Devolutions/devolutions-gateway/issues/1108)) ([2420b07d21](https://github.com/Devolutions/devolutions-gateway/commit/2420b07d21b40b11a97f3094559740bd186156c3)) 

  This year we added some background tasks in the Gateway that should
  not be canceled, or if they are, should be restarted later. Essentially
  two tasks: mass deletion of recordings (relatively important, but
  it's always possible to launch indexing in DVLS in case of a problem)
  and remuxing recordings to webm format (good to have). If the service
  is killed in the middle of one of these operations, we should resume
  execution on the next startup.
  
  This persistent job queue is implemented using Turso’s libSQL. Using
  libSQL (or SQLite) for implementing the queue allow us to benefit from
  all the work put into implementing a reliable, secure and performant
  disk-based database instead of attempting to implement our own ad-hoc
  storage and debugging it forever.

- _dgw_: add agent version field to heartbeat API ([#1122](https://github.com/Devolutions/devolutions-gateway/issues/1122)) ([83fbddb5a4](https://github.com/Devolutions/devolutions-gateway/commit/83fbddb5a465587716b3ebcc1a8ab2c424b50559)) 

- _jetsocat_: Schannel diagnostics for Windows ([#1125](https://github.com/Devolutions/devolutions-gateway/issues/1125)) ([991d856dea](https://github.com/Devolutions/devolutions-gateway/commit/991d856deaed652722b8b10cdeaf64fb7a3442c8)) ([ARC-255](https://devolutions.atlassian.net/browse/ARC-255)) 

  These diagnostics will return detailed information about how Windows
  will understand the specified certification chain.

### Bug Fixes

- _webapp_: session toolbar loading issues ([#1106](https://github.com/Devolutions/devolutions-gateway/issues/1106)) ([1442a1dc6f](https://github.com/Devolutions/devolutions-gateway/commit/1442a1dc6fa3871f7cf8463c89c80b587b8f82b2)) ([DGW-230](https://devolutions.atlassian.net/browse/DGW-230))

- _webapp_: active session connection status in menu ([#1115](https://github.com/Devolutions/devolutions-gateway/issues/1115)) ([45f396af9c](https://github.com/Devolutions/devolutions-gateway/commit/45f396af9c6e151db4241841ae71fc9688dfe0bb)) ([DGW-231](https://devolutions.atlassian.net/browse/DGW-231)) 

- _dgw_: improve logs of rdp extension module ([#1120](https://github.com/Devolutions/devolutions-gateway/issues/1120)) ([a068fb46e7](https://github.com/Devolutions/devolutions-gateway/commit/a068fb46e77499b1c91f1c343fd148aed1f0ec33)) 

- _dgw_: lower the level of the control code log ([#1123](https://github.com/Devolutions/devolutions-gateway/issues/1123)) ([85850304f6](https://github.com/Devolutions/devolutions-gateway/commit/85850304f6d7a95104c4e9bf96ee997deaffd3b2)) 

## 2024.3.5 (2024-11-12)

### Bug Fixes

- _webapp_: the initial 401 error is shown when it should not ([#1102](https://github.com/Devolutions/devolutions-gateway/issues/1102)) ([b54a666776](https://github.com/Devolutions/devolutions-gateway/commit/b54a666776420106bb694d08700e7ae234b9ab51)) ([DGW-226](https://devolutions.atlassian.net/browse/DGW-226)) 

## 2024.3.4 (2024-11-08)

### Features

- _jetsocat_: make doctor returns links to x509.io ([#1059](https://github.com/Devolutions/devolutions-gateway/issues/1059)) ([ce68fdd1d3](https://github.com/Devolutions/devolutions-gateway/commit/ce68fdd1d3b5257654df7f38743a0d875677960b)) 

  Returns a link to x509.io Certificate Viewer in order to inspect the
  certification chain conveniently.

- _dgw_: shadowing player web-component ([#1075](https://github.com/Devolutions/devolutions-gateway/issues/1075)) ([5169f60622](https://github.com/Devolutions/devolutions-gateway/commit/5169f6062231b92b87236ec38b6987f18659dfdf)) 

- _dgw_: /jet/jrec/delete endpoint for mass deletion ([#1093](https://github.com/Devolutions/devolutions-gateway/issues/1093)) ([341d455f6c](https://github.com/Devolutions/devolutions-gateway/commit/341d455f6c3440f6e98f75fa70e765a0fa59dffe)) ([DGW-219](https://devolutions.atlassian.net/browse/DGW-219)) 

  A new endpoint not taking any parameter via the request path.
  Instead, a list of session IDs is provided in the request body.

### Improvements

- _dgw_: disallow SCOPE tokens missing the jti claim ([#1082](https://github.com/Devolutions/devolutions-gateway/issues/1082)) ([78396b5e14](https://github.com/Devolutions/devolutions-gateway/commit/78396b5e14e4fe463c15ef09cf1fb902ef751658)) 

  DVLS generates this claim since its version 2022.1.9.
  This version is almost three years old, and already completely phased
  out, as such it’s more than reasonable to stop supporting this kind
  of token.

### Bug Fixes

- _dgw_: the recording policy wasn't set for RDP via web ([#1044](https://github.com/Devolutions/devolutions-gateway/issues/1044)) ([01fb589311](https://github.com/Devolutions/devolutions-gateway/commit/01fb589311fb25cf6e5c5f27e4b7a55708af5ae7)) 

- _dgw_: support for .cast files that have two slices with the same timestamp in recording player ([#1054](https://github.com/Devolutions/devolutions-gateway/issues/1054)) ([8ed5163f3a](https://github.com/Devolutions/devolutions-gateway/commit/8ed5163f3a6cf64d789cc43734f10503db88705f)) 

- _dgw_: allow any header to be set in browser JavaScript HTTP requests ([#1083](https://github.com/Devolutions/devolutions-gateway/issues/1083)) ([0a7c80898a](https://github.com/Devolutions/devolutions-gateway/commit/0a7c80898a998827ba42831b6adaa07b70f974ef)) 

  We don’t expose any header particularly sensitive from the Devolutions
  Gateway, and the future HTTP bridge will always require a token which
  is only issued on a per-need basis. In fact, in such cases we actually
  want to allow virtually any header to be used for web-based integration
  of various web services (e.g.: VMware dashboard).
  The restriction imposed by the token requirement is strong enough.

- _dgw_: better custom recording paths handling in heartbeat endpoint ([#1097](https://github.com/Devolutions/devolutions-gateway/issues/1097)) ([c1d047c190](https://github.com/Devolutions/devolutions-gateway/commit/c1d047c1907c95cc2b2198b66f623ddbd8cc66bd)) ([DGW-218](https://devolutions.atlassian.net/browse/DGW-218)) 

  On Windows, the std::fs::canonicalize function returns
  Windows NT UNC paths, but our code detecting the mount point does not
  understand that.
  We use dunce to handle that for us instead.

## 2024.3.3 (2024-10-02)

### Features

- _pedm_: add context menu icon resource ([#990](https://github.com/Devolutions/devolutions-gateway/issues/990)) ([263de985cc](https://github.com/Devolutions/devolutions-gateway/commit/263de985cc7eec51cb906d8e0d3669d827e1dfcc)) 

- _agent_: devolutions-session bootstrap ([#997](https://github.com/Devolutions/devolutions-gateway/issues/997)) ([f8b291d908](https://github.com/Devolutions/devolutions-gateway/commit/f8b291d9080c5c541f85c434e5fd23a39319f6b5)) 

- _jetsocat_: Windows named pipes and Unix sockets ([#1022](https://github.com/Devolutions/devolutions-gateway/issues/1022)) ([b13caba5b6](https://github.com/Devolutions/devolutions-gateway/commit/b13caba5b6a3481861e5cf1595c33e3d0968c93c)) 

- _jetsocat_: new doctor subcommand for diagnostics ([#1030](https://github.com/Devolutions/devolutions-gateway/issues/1030)) ([6ed8591b38](https://github.com/Devolutions/devolutions-gateway/commit/6ed8591b3865de82c6b3984ded2e335880f2b379)) 

### Bug Fixes

- _pwsh_: trace more info when importing Certificate from PFX ([#992](https://github.com/Devolutions/devolutions-gateway/issues/992)) ([5de155738a](https://github.com/Devolutions/devolutions-gateway/commit/5de155738a872dcdba922ea54354121277b27c93)) 

- _dgw_: set dwShareMode for recording files on Windows ([#1007](https://github.com/Devolutions/devolutions-gateway/issues/1007)) ([4df3c854ca](https://github.com/Devolutions/devolutions-gateway/commit/4df3c854cae6642f6c771621c68ef79c478db796)) 

  On Windows, the default default share_mode set when opening a new file
  is `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`.
  
  We now override the share_mode and set it to `FILE_SHARE_READ`.
  
  This makes the recording process more robust by ensuring no other
  process can write or delete the files while the Devolutions Gateway
  is actively writing it.

- _jetsocat,dgw_: add backpressure in JMUX proxy ([41ea3ee3f0](https://github.com/Devolutions/devolutions-gateway/commit/41ea3ee3f03254c1415624d2344dd9b2dca38d65)) 

  The memory consumption of the JMUX proxy was unbounded because we used
  an unbounded mpsc channel for message passing.
  
  Here is a `jetsocat-bench.nu` run against master:

- _dgw_: start the recording player immediately when tab is open ([#1024](https://github.com/Devolutions/devolutions-gateway/issues/1024)) ([6506b08ee2](https://github.com/Devolutions/devolutions-gateway/commit/6506b08ee2e604867bc73c46c08b6b42ba716745)) ([RDMW-16402](https://devolutions.atlassian.net/browse/RDMW-16402)) 

## 2024.3.2 (2024-08-20)

### Features

- _agent_: initial PEDM implementation ([1ed573ae54](https://github.com/Devolutions/devolutions-gateway/commit/1ed573ae546d17582e6cb1209d588d21e8b47236)) 

### Improvements

- _dgw_: log KDC domain when throwing the error ([#963](https://github.com/Devolutions/devolutions-gateway/issues/963)) ([873217c804](https://github.com/Devolutions/devolutions-gateway/commit/873217c8042167bf378613f812b3db2a399d256a)) 

  We now print the name of the requested domain when the requested
  domain didn't match the authorized (expected) domain.

- _dgw_: accept subject name even if it does not match the hostname ([1f40b45bae](https://github.com/Devolutions/devolutions-gateway/commit/1f40b45baed4c4aca71344de30d826b354029086)) 

  Configurations where the certificate subject name does not match the
  hostname are now accepted.
  Instead, a few warning and debug log records are added to help
  discover configuration issues in case of problem.
  The problem with the strict approach we had previously is that we
  may reject valid configurations where the hostname was actually
  matched by one of the subject alternative names in the certificate.

### Performance

- _jetsocat_: use a larger buffer for plain forwarding ([#968](https://github.com/Devolutions/devolutions-gateway/issues/968)) ([6c18ff1fc1](https://github.com/Devolutions/devolutions-gateway/commit/6c18ff1fc133ecf7bb00ff0a235494988f479e19)) 

  By increasing the size of the intermediate buffer from 8k to 16k,
  performance of raw TCP forwarding is increased by ~19.4%.
  
  Performance was measured using `iperf` on local network.

- _jetsocat,dgw_: major throughput improvement for JMUX proxy (Devolutions Gateway Tunnel) ([#973](https://github.com/Devolutions/devolutions-gateway/issues/973)) ([32de1d50de](https://github.com/Devolutions/devolutions-gateway/commit/32de1d50de509559e2b8f2d6c7e1259c0db85cb1)) ([#975](https://github.com/Devolutions/devolutions-gateway/issues/975)) ([8ebfd2316d](https://github.com/Devolutions/devolutions-gateway/commit/8ebfd2316d2bcc1355e9dadd3d379b635c74bb23)) ([#976](https://github.com/Devolutions/devolutions-gateway/issues/976)) ([11efaa5cfe](https://github.com/Devolutions/devolutions-gateway/commit/11efaa5cfe1a87d3880c82a27e37a4da9d38ed4e)) ([#977](https://github.com/Devolutions/devolutions-gateway/issues/977)) ([6b77a993ab](https://github.com/Devolutions/devolutions-gateway/commit/6b77a993abdfb9022babf35194b66c135c06fa53)) ([DGW-202](https://devolutions.atlassian.net/browse/DGW-202)) ([#980](https://github.com/Devolutions/devolutions-gateway/issues/980)) ([53af6fa7c7](https://github.com/Devolutions/devolutions-gateway/commit/53af6fa7c7bab58498b8b0e82d5f7998efe0c368))

  See [JMUX-proxy-performance.md](./docs/JMUX-proxy-performance.md).

### Build

- _dgw_: update cryptography dependencies ([787027cbf9](https://github.com/Devolutions/devolutions-gateway/commit/787027cbf96c19a440a401512f9b351b340632e6)) 

  We keep using ring as our crypto provider for now.

## 2024.3.1 (2024-08-01)

### Features

- _dgw_: dynamically load XMF native lib on startup ([#939](https://github.com/Devolutions/devolutions-gateway/issues/939)) ([86dee2631a](https://github.com/Devolutions/devolutions-gateway/commit/86dee2631a210cf89e07727bec52cc773f23e8e8)) 

  The `DGATEWAY_LIB_XMF_PATH` environment variable can be used optionally to specify the path to
  the XMF native library.

- _dgw_: remux webm files when video recording ends ([#943](https://github.com/Devolutions/devolutions-gateway/issues/943)) ([cc787ef691](https://github.com/Devolutions/devolutions-gateway/commit/cc787ef69195cc55dbd001159b19a61d70fe6404)) 

### Bug Fixes

- _dgw_: fix recording player parsing problem ([#937](https://github.com/Devolutions/devolutions-gateway/issues/937)) ([cdf08a3e2c](https://github.com/Devolutions/devolutions-gateway/commit/cdf08a3e2cd3357af5a68573aa5ba7fe3ad07862)) ([DPS-11197](https://devolutions.atlassian.net/browse/DPS-11197)) 

  - Remove usage of btoa, it fails on different charset.

  - Add 1 millisecond if the time of previous event is the same at the next event.
    Otherwise, the player will throw an error.

- _webapp_: fix RDP connection form - set pre connection blob as not required ([#950](https://github.com/Devolutions/devolutions-gateway/issues/950)) ([c684994fce](https://github.com/Devolutions/devolutions-gateway/commit/c684994fcec84b376a716725a72c8e856e59ecac)) 

- _webapp_: add tooltip ellipsis for long netscan service names ([#946](https://github.com/Devolutions/devolutions-gateway/issues/946)) ([5e4b3080d6](https://github.com/Devolutions/devolutions-gateway/commit/5e4b3080d6f6ce8525bf36d3fff2da8d56782276)) ([DGW-204](https://devolutions.atlassian.net/browse/DGW-204))

- _dgw_: [**breaking**] jet_rec claim is now a string ([#957](https://github.com/Devolutions/devolutions-gateway/issues/957)) ([59bb0af249](https://github.com/Devolutions/devolutions-gateway/commit/59bb0af249ad99a616e2b6308db7bbab84b55068)) 

  Possible values are:
  
  - `none`: No policy to enforce (recording is optional)
  
  - `stream`: An external application (e.g.: RDM) must push the
    recording stream via a separate websocket connection
  
  - `proxy`: Session must be recorded directly at Devolutions Gateway
    level (not implemented yet)

  Note: Up until now, Devolutions Gateway was rejecting sessions when this claim was found because it couldn’t upheld
  the policy. It’s effectively not breaking anything which wasn’t already broken previously.

## 2024.3.0 (2024-07-24)

### Features

- _agent_: Devolutions Gateway service updater ([#889](https://github.com/Devolutions/devolutions-gateway/issues/889)) ([92f86bf51b](https://github.com/Devolutions/devolutions-gateway/commit/92f86bf51b072699a86173affda5b54cced1fc07)) 

- _dgw_: add API to trigger Devolutions Gateway update ([#890](https://github.com/Devolutions/devolutions-gateway/issues/890)) ([799e518c15](https://github.com/Devolutions/devolutions-gateway/commit/799e518c154db18d8895b96a08eec336ff70edcb)) 

- _dgw_: support .cast terminal recording files ([#900](https://github.com/Devolutions/devolutions-gateway/issues/900)) ([d1f7559a3e](https://github.com/Devolutions/devolutions-gateway/commit/d1f7559a3ee422c3e0696ed9f1ccc02eb17f9e7d)) 

  The .cast extension is used for "asciicast" files, i.e.: asciinema cast files.
  This is a widely used terminal playback format.

### Bug Fixes

- _dgw_: preserve DGW access URI base in recording player ([#899](https://github.com/Devolutions/devolutions-gateway/issues/899)) ([92f87c8cea](https://github.com/Devolutions/devolutions-gateway/commit/92f87c8ceac7f16e5f25cc68578474e7a4a17ee9)) 

  This is notably important for DVLS side by side setups.

- _dgw_: fix cast file not working in recording player page ([#904](https://github.com/Devolutions/devolutions-gateway/issues/904)) ([c6985152a2](https://github.com/Devolutions/devolutions-gateway/commit/c6985152a297c7a9b949781e6efc1f6b36be85d0)) 

- _dgw_: enforce recording policy ([#906](https://github.com/Devolutions/devolutions-gateway/issues/906)) ([13ed397eee](https://github.com/Devolutions/devolutions-gateway/commit/13ed397eeea965e696bf811ef774cfaf1e2bb8ac)) ([DGW-86](https://devolutions.atlassian.net/browse/DGW-86)) 

  When recording flag is set and recording stream is closed, the associated
  session is killed within 10 seconds.

- _dgw_: support for `jet_rec` claim in JMUX tokens ([#909](https://github.com/Devolutions/devolutions-gateway/issues/909)) ([8b0c3eb80b](https://github.com/Devolutions/devolutions-gateway/commit/8b0c3eb80b631307995a168d3839118874466fc8)) 

- _dgw_: recording player now scales with the size of the window ([#922](https://github.com/Devolutions/devolutions-gateway/issues/922)) ([4cb95a5e0c](https://github.com/Devolutions/devolutions-gateway/commit/4cb95a5e0c19a92909df99894796e5f818cb7e1b)) ([DGW-198](https://devolutions.atlassian.net/browse/DGW-198)) 

## 2024.2.3 (2024-06-18)

### Bug Fixes

- _installer_: fix parsing errors with configuration check ([#893](https://github.com/Devolutions/devolutions-gateway/issues/893)) ([4f89688316](https://github.com/Devolutions/devolutions-gateway/commit/4f8968831698bb82afe06eb69421c6d984c7b062))

- _installer_: package web player ([#894](https://github.com/Devolutions/devolutions-gateway/issues/894)) ([bbee301682](https://github.com/Devolutions/devolutions-gateway/commit/bbee301682dbdb8191a678a5853d92586eb883ff))

## 2024.2.2 (2024-06-18)

### Features

- _installer_: add a basic configuration check ([#888](https://github.com/Devolutions/devolutions-gateway/issues/888)) ([2c3877e802](https://github.com/Devolutions/devolutions-gateway/commit/2c3877e8023ea8bfa590dfd4d29a5d164ddb02b7)) 

### Bug Fixes

- _dgw_: IP restrictions fallback for ngrok TCP listeners ([#881](https://github.com/Devolutions/devolutions-gateway/issues/881)) ([c2635ec6dc](https://github.com/Devolutions/devolutions-gateway/commit/c2635ec6dca3c9820c909d7e3337311481a0376d)) ([DGW-193](https://devolutions.atlassian.net/browse/DGW-193)) 

  Now properly fallbacks to disabling IP restriction rules for TCP
  listeners as well.

- _dgw_: rework network interface DTO definition ([#871](https://github.com/Devolutions/devolutions-gateway/issues/871)) ([bc2cb96f9d](https://github.com/Devolutions/devolutions-gateway/commit/bc2cb96f9ddf6f36d3a89f9b4db4bccfb39227fa)) ([DGW-133](https://devolutions.atlassian.net/browse/DGW-133)) 

## 2024.2.1 (2024-05-22)

### Bug Fixes

- _installer_: use Win32 to set file permissions ([#869](https://github.com/Devolutions/devolutions-gateway/issues/869)) ([813fc7f3bc](https://github.com/Devolutions/devolutions-gateway/commit/813fc7f3bc2c96793f2c4a6c99f7a8067402381e)) 

## 2024.2.0 (2024-05-21)

### Features

- _webapp_: allow ssh client to use encrypted ssh keys ([#856](https://github.com/Devolutions/devolutions-gateway/issues/856)) ([6424c40ecb](https://github.com/Devolutions/devolutions-gateway/commit/6424c40ecbb975bbca05be476e11164a1e7b76c9)) 

### Improvements

- _webapp_: fix netscan result duplicate and performance improvement ([#845](https://github.com/Devolutions/devolutions-gateway/issues/845)) ([f447381294](https://github.com/Devolutions/devolutions-gateway/commit/f44738129446f3d609956d09674440b8efa7155e)) ([DGW-184](https://devolutions.atlassian.net/browse/DGW-184))

### Bug Fixes

- _webapp_: new version button is available even when a more recent version is used ([#846](https://github.com/Devolutions/devolutions-gateway/issues/846)) ([2b92c9ab3b](https://github.com/Devolutions/devolutions-gateway/commit/2b92c9ab3b7dc94007746be4eff5434fc3b1de64)) ([DGW-182](https://devolutions.atlassian.net/browse/DGW-182))

- _webapp_: fix misaligned "Fill form" buttons when the hostname is too long ([#844](https://github.com/Devolutions/devolutions-gateway/issues/844)) ([1b8a6ebe9c](https://github.com/Devolutions/devolutions-gateway/commit/1b8a6ebe9c57469ce690380b480ce081842a3271)) ([DGW-180](https://devolutions.atlassian.net/browse/DGW-180))

- _webapp_: fix force rescan button ([#847](https://github.com/Devolutions/devolutions-gateway/issues/847)) ([a08dd3159e](https://github.com/Devolutions/devolutions-gateway/commit/a08dd3159eb6ee5000d9214ac1f2664531b2e78d)) ([DGW-185](https://devolutions.atlassian.net/browse/DGW-185)) 

- _webapp_: add tooltip to menu warning icon when session is closed ([#852](https://github.com/Devolutions/devolutions-gateway/issues/852)) ([b4ed845695](https://github.com/Devolutions/devolutions-gateway/commit/b4ed8456956917521a37e5ac24bae10742705175)) ([DGW-145](https://devolutions.atlassian.net/browse/DGW-145)) 

- _webapp_: prevent suspicious "e" console logs ([#851](https://github.com/Devolutions/devolutions-gateway/issues/851)) ([cbf9bd360e](https://github.com/Devolutions/devolutions-gateway/commit/cbf9bd360e6dd2afe75de511e966ce748e129ca6)) ([DGW-164](https://devolutions.atlassian.net/browse/DGW-164)) 

  Downgrade the Primeng package as the log was introduced in version 16.5.0.

- _webapp_: connect session button stays grayed out intermittently ([#855](https://github.com/Devolutions/devolutions-gateway/issues/855)) ([3fdce898e5](https://github.com/Devolutions/devolutions-gateway/commit/3fdce898e55c19e0217816020cb1ed3316b067f0)) ([DGW-183](https://devolutions.atlassian.net/browse/DGW-183)) 

- _dgw_: write new JRL into a temporary file, and swap on success ([#857](https://github.com/Devolutions/devolutions-gateway/issues/857)) ([d91f1cfb6a](https://github.com/Devolutions/devolutions-gateway/commit/d91f1cfb6a982be7c49e3fbdc31ce46a4ce4e20b)) ([DGW-104](https://devolutions.atlassian.net/browse/DGW-104)) 

  It’s preferable to proceed like this to avoid losing current JRL file
  if the file is truncated without being rewritten successfully immediately.

- _pwsh_: fix reading .pem files from PowerShell runspace ([#859](https://github.com/Devolutions/devolutions-gateway/issues/859)) ([98437f6f4e](https://github.com/Devolutions/devolutions-gateway/commit/98437f6f4e836d4cdaa3fdce79d70aeda977c1bf)) 

- _webapp_: format the error backtrace to show line breaks ([#860](https://github.com/Devolutions/devolutions-gateway/issues/860)) ([7e50a04dbd](https://github.com/Devolutions/devolutions-gateway/commit/7e50a04dbdba2e2d33dd9fa18dd6a06d7189624c)) ([DGW-169](https://devolutions.atlassian.net/browse/DGW-169)) 

- _webapp_: menu icon does not update on error for RDP, ARD, VNC ([#861](https://github.com/Devolutions/devolutions-gateway/issues/861)) ([235e3a72f5](https://github.com/Devolutions/devolutions-gateway/commit/235e3a72f511a035b4666f3a721b77a377d4a591)) ([DGW-168](https://devolutions.atlassian.net/browse/DGW-168)) 

- _webapp_: tooltip for the selected protocol is always set to RDP ([#862](https://github.com/Devolutions/devolutions-gateway/issues/862)) ([717d53e149](https://github.com/Devolutions/devolutions-gateway/commit/717d53e1494cfe796ed2978c1aa2757753ef0c95)) ([DGW-187](https://devolutions.atlassian.net/browse/DGW-187)) 

- _dgw_: prevent error traces caused by browser behavior ([#864](https://github.com/Devolutions/devolutions-gateway/issues/864)) ([25b86ea1b3](https://github.com/Devolutions/devolutions-gateway/commit/25b86ea1b3ff63c692eacceed6abb43248ca85f2)) ([DGW-128](https://devolutions.atlassian.net/browse/DGW-128)) 

  Since those are not actual errors, this was creating noise in the logs.

### Performance

- _dgw_: keep HTTP connections open for 10 minutes ([#863](https://github.com/Devolutions/devolutions-gateway/issues/863)) ([245e2cfb26](https://github.com/Devolutions/devolutions-gateway/commit/245e2cfb26ae4a6e39e865c506cd557e551a67c6)) 

  Most browsers will keep HTTP connections open to increase throughput
  when performing subsequent transactions.
  For simplicity, we don’t distinguish between idle and non-idle
  connections.

### Build

- _webapp_: build using production profile ([#853](https://github.com/Devolutions/devolutions-gateway/issues/853)) ([fbbcbbe96c](https://github.com/Devolutions/devolutions-gateway/commit/fbbcbbe96ce901b9103d32d89ead5a54284bd02b)) 

## 2024.1.6 (2024-05-06)

### Features

- _webapp_: add ssh key authentication ([#796](https://github.com/Devolutions/devolutions-gateway/issues/796)) ([a884cbb8ff](https://github.com/Devolutions/devolutions-gateway/commit/a884cbb8ff313496fb3d4072e67ef75350c40c03)) 

- _dgw_: add /jet/jrec/play endpoint ([#806](https://github.com/Devolutions/devolutions-gateway/issues/806)) ([3e7aa30da7](https://github.com/Devolutions/devolutions-gateway/commit/3e7aa30da7b6f6771cf63c8e714ea851d54c4475)) ([DGW-111](https://devolutions.atlassian.net/browse/DGW-111)) 

- _webapp_: network scanning ([#826](https://github.com/Devolutions/devolutions-gateway/issues/826)) ([1e4a18a23c](https://github.com/Devolutions/devolutions-gateway/commit/1e4a18a23c3a2921bbaa174d4c9c7fbcb3bef83b)) ([DGW-119](https://devolutions.atlassian.net/browse/DGW-119))

- _dgw_: return disk space available for recordings ([#827](https://github.com/Devolutions/devolutions-gateway/issues/827)) ([c0776d43de](https://github.com/Devolutions/devolutions-gateway/commit/c0776d43de0da63aa7a40ef40ae3ba456f8aedac)) ([DGW-100](https://devolutions.atlassian.net/browse/DGW-100)) 

  The total and available space used for storing recordings is now
  returned inside the heartbeat response.
  
  If the system does not support this operation, the fields are
  excluded from the response.

- _dgw_: add `/jet/jrec/delete/<ID>` endpoint ([#834](https://github.com/Devolutions/devolutions-gateway/issues/834)) ([0965f4e2a7](https://github.com/Devolutions/devolutions-gateway/commit/0965f4e2a7f5b39a1f3f93a1f8a1f2c0c77aa961)) ([DGW-96](https://devolutions.atlassian.net/browse/DGW-96)) 

  This new endpoint is used for deleting recordings and allow the
  service provider (e.g.: DVLS) to delete them according to its
  policy.

- _dgw_: add `recording_storage_is_writeable` in heartbeat ([#835](https://github.com/Devolutions/devolutions-gateway/issues/835)) ([a209dc6933](https://github.com/Devolutions/devolutions-gateway/commit/a209dc6933a03c0e57e5f6ce65f966e765741d88)) ([DGW-175](https://devolutions.atlassian.net/browse/DGW-175)) 

- _dgw_: WebM player for remote desktop recordings ([#832](https://github.com/Devolutions/devolutions-gateway/issues/832)) ([58362b9c4a](https://github.com/Devolutions/devolutions-gateway/commit/58362b9c4a7ea7a8752a8921e6b65c6390524d2f)) ([DGW-110](https://devolutions.atlassian.net/browse/DGW-110)) 

  Adds a video and xterm player at the `GET /jet/jrec/play` endpoint which
  supports multiple videos and builds the page dynamically based on the
  type of recording.

### Improvements

- _webapp_: update IronVNC to 0.2.2 ([#808](https://github.com/Devolutions/devolutions-gateway/issues/808)) ([1fc0242eee](https://github.com/Devolutions/devolutions-gateway/commit/1fc0242eeef8971f2f4e270253ae3c6b6cc09eb7)) ([DGW-138](https://devolutions.atlassian.net/browse/DGW-138)) 

  - Improve MVS codec performance by about 60%
  - Re-enable MVS codec

- _webapp_: add analytics ([#813](https://github.com/Devolutions/devolutions-gateway/issues/813)) ([55d3749e3f](https://github.com/Devolutions/devolutions-gateway/commit/55d3749e3fa94e0d2ee70bfb71bb0b07ee92cf13)) 

### Bug Fixes

- _dgw_: error code on service startup failure ([#816](https://github.com/Devolutions/devolutions-gateway/issues/816)) ([66e7ce2599](https://github.com/Devolutions/devolutions-gateway/commit/66e7ce2599f2950d0e845e76628f7bb0edbfbdb1)) ([DGW-174](https://devolutions.atlassian.net/browse/DGW-174)) 

  Instead of panicking when failing to start the service, we instead
  attempt to log the error to the log file and return an error code.

- _webapp_: login screen not shown when opening /jet/webapp/client/ ([#839](https://github.com/Devolutions/devolutions-gateway/issues/839)) ([b58b03832f](https://github.com/Devolutions/devolutions-gateway/commit/b58b03832ff8a1c4402447707665127b5258d8b9)) ([DGW-176](https://devolutions.atlassian.net/browse/DGW-176)) 

- _installer_: [**breaking**] install Gateway service as NetworkService ([#838](https://github.com/Devolutions/devolutions-gateway/issues/838)) ([1c8a7d2e0a](https://github.com/Devolutions/devolutions-gateway/commit/1c8a7d2e0a7a7498ecc8cf3a5cd37dcd71dee6c3)) 

### Performance

- _dgw_: use a buffer of 1k bytes for ARD VNC sessions ([#809](https://github.com/Devolutions/devolutions-gateway/issues/809)) ([5697097561](https://github.com/Devolutions/devolutions-gateway/commit/5697097561d5569cea91d497ddb70e9c460da741)) ([DGW-138](https://devolutions.atlassian.net/browse/DGW-138)) 

  Apple ARD uses the so-called MVS video codec.
  It is a tricky codec: Apple didn't implement proper congestion control, so it's basically just TCP controlling the flow (not by much).
  Our MVS implementation for the web client is obviously not as fast as the native one, and can’t keep up when there are too much data in transit.
  To reduce the amount of data in transit, we reduced the size of the copy buffer when using web socket forwarding endpoint and if the application protocol of the session is set to ARD.

### Build

- Bump Rust toolchain to 1.77.2 ([#828](https://github.com/Devolutions/devolutions-gateway/issues/828)) ([8898dfcce4](https://github.com/Devolutions/devolutions-gateway/commit/8898dfcce4fd7757f78943159e026d959d3269e1)) 

- Set content type on macOS jetsocat binary ([#800](https://github.com/Devolutions/devolutions-gateway/issues/800)) ([6e878d8db0](https://github.com/Devolutions/devolutions-gateway/commit/6e878d8db0dd1c42ede7e3fd0cbb9327969c767c)) 

## 2024.1.5 (2024-04-04)

### Bug Fixes

- _installer_: prevent possible prompt for firewall access in Windows installer ([f9760f2a1b](https://github.com/Devolutions/devolutions-gateway/commit/f9760f2a1b70cb000a63780eef2d279ce17a3ec7)) 

## 2024.1.4 (2024-03-22)

### Bug Fixes

- _installer_: add webapp client frontend to .deb package ([#770](https://github.com/Devolutions/devolutions-gateway/issues/770)) ([9832a6ad3b](https://github.com/Devolutions/devolutions-gateway/commit/9832a6ad3b566e5389f5375972831b074283f0ef)) 

- _dgw_: resolve web frontend on Linux ([#772](https://github.com/Devolutions/devolutions-gateway/issues/772)) ([dff788c56b](https://github.com/Devolutions/devolutions-gateway/commit/dff788c56b0770b38fefb34f822f3da94adfc055)) 

### Build

- _jetsocat_: build jetsocat for linux-arm64 target ([#765](https://github.com/Devolutions/devolutions-gateway/issues/765)) ([1ccfd690e0](https://github.com/Devolutions/devolutions-gateway/commit/1ccfd690e0030a976bb0d6a0f1fd9b508026d05e)) 

## 2024.1.3 (2024-03-08)

### Features

- _webapp_: version number at the bottom of the app menu ([#752](https://github.com/Devolutions/devolutions-gateway/issues/752)) ([e46b4fc5a9](https://github.com/Devolutions/devolutions-gateway/commit/e46b4fc5a9eb237dd49d6f30650866be0323630b)) 

- _webapp_: check if a new version is available ([#757](https://github.com/Devolutions/devolutions-gateway/issues/757)) ([d2d8811c36](https://github.com/Devolutions/devolutions-gateway/commit/d2d8811c3688de3ef675599412db20b06a63bd3e)) 

- _webapp_: bump iron-remote-gui-vnc to 0.2.1 ([#754](https://github.com/Devolutions/devolutions-gateway/issues/754)) ([6c3df0c18e](https://github.com/Devolutions/devolutions-gateway/commit/6c3df0c18e71dd11cb72c4fc3cb54f989eaa6682)) 

  - Support for client-side rendered hardware-accelerated cursors

### Improvements

- _webapp_: improve the error catching for VNC and ARD ([#739](https://github.com/Devolutions/devolutions-gateway/issues/739)) ([d34e188aba](https://github.com/Devolutions/devolutions-gateway/commit/d34e188aba0e0a1ace4747bc9dbeaf7ca3e26824)) ([DGW-157](https://devolutions.atlassian.net/browse/DGW-157)) 

### Bug Fixes

- _webapp_: update IronVNC to 0.1.6 ([#749](https://github.com/Devolutions/devolutions-gateway/issues/749)) ([ffc4427dca](https://github.com/Devolutions/devolutions-gateway/commit/ffc4427dca1504e1180c7401e7d086e10adddc5c)) 

  - fix connection not shut down properly

- _webapp_: shutdown not called when closing from left menu ([#750](https://github.com/Devolutions/devolutions-gateway/issues/750)) ([ace64d3eb6](https://github.com/Devolutions/devolutions-gateway/commit/ace64d3eb6dcf5dc3e646937288708f0c1f39d49)) ([DGW-167](https://devolutions.atlassian.net/browse/DGW-167)) 

- _installer_: properly write ARP InstallLocation on fresh installs ([270c4e981d](https://github.com/Devolutions/devolutions-gateway/commit/270c4e981d689bc25b681c4b76b535eb38a79c41)) 

- _webapp_: show error backtrace for VNC, ARD and RDP clients ([#751](https://github.com/Devolutions/devolutions-gateway/issues/751)) ([c5caf5ab25](https://github.com/Devolutions/devolutions-gateway/commit/c5caf5ab25d16e1cae2b04600a0366e5f759f5a0)) ([DGW-162](https://devolutions.atlassian.net/browse/DGW-162)) 

## 2024.1.2 (2024-03-05)

### Bug Fixes

- _webapp_: authentication list state is not preserved on error ([#735](https://github.com/Devolutions/devolutions-gateway/issues/735)) ([f2852d99ad](https://github.com/Devolutions/devolutions-gateway/commit/f2852d99adc1f108a4fdf9b80bf6504d1c81d592)) ([DGW-147](https://devolutions.atlassian.net/browse/DGW-147)) 

- _webapp_: fix web form controls data submission ([#736](https://github.com/Devolutions/devolutions-gateway/issues/736)) ([d2f793b71f](https://github.com/Devolutions/devolutions-gateway/commit/d2f793b71f8aa0e5713de6347d0e846c4f649e21)) ([DGW-151](https://devolutions.atlassian.net/browse/DGW-151)) 

- _webapp_: add favicon ([#738](https://github.com/Devolutions/devolutions-gateway/issues/738)) ([2fe051369d](https://github.com/Devolutions/devolutions-gateway/commit/2fe051369d4525054063bdecdec9bb2004c81e25)) 

- _webapp_: configure angular production build ([#737](https://github.com/Devolutions/devolutions-gateway/issues/737)) ([52b58b92bd](https://github.com/Devolutions/devolutions-gateway/commit/52b58b92bd3fadbff74a4bd9879f9d7889828207)) ([DGW-144](https://devolutions.atlassian.net/browse/DGW-144)) 

- _webapp_: web form UI - fix spinner for autocomplete ([#740](https://github.com/Devolutions/devolutions-gateway/issues/740)) ([8649bd3eac](https://github.com/Devolutions/devolutions-gateway/commit/8649bd3eacdd66cfa492f3840dfd413b07be6786)) 

- _webapp_: bump IronVNC and IronRDP packages ([#744](https://github.com/Devolutions/devolutions-gateway/issues/744)) ([6677ed0a41](https://github.com/Devolutions/devolutions-gateway/commit/6677ed0a4178908ed6d398939010a958c229fd6d)) 

  - RDP: fix performance flags
  - VNC: better error status codes on authentication
  - VNC: fix initial screen state not being properly painted

- _pwsh_: support for non-PEM, binary certificate files ([#745](https://github.com/Devolutions/devolutions-gateway/issues/745)) ([6f7589f598](https://github.com/Devolutions/devolutions-gateway/commit/6f7589f59834c10ef302de8735f0c9900bcf2c75)) ([DGW-135](https://devolutions.atlassian.net/browse/DGW-135)) 

- _webapp_: update fontscdn link ([#729](https://github.com/Devolutions/devolutions-gateway/issues/729)) ([989e5b98fc](https://github.com/Devolutions/devolutions-gateway/commit/989e5b98fc2be511fde9fd40fd3af1f2b1916b38)) 

## 2024.1.1 (2024-02-29)

### Features

- _webapp_: bump IronVNC and IronRDP packages ([#730](https://github.com/Devolutions/devolutions-gateway/issues/730)) ([dd46b48559](https://github.com/Devolutions/devolutions-gateway/commit/dd46b4855901176407384023fc7abf8d720e81e6)) 

  - RDP: enable performance flags
  - VNC: disable MVS codec for ARD
  - VNC: clipboard support

### Bug Fixes

- _installer_: layout tweaks for better HiDPI support ([#724](https://github.com/Devolutions/devolutions-gateway/issues/724)) ([dd864ba80e](https://github.com/Devolutions/devolutions-gateway/commit/dd864ba80ec7cb7799584a168fbfd747e067c333)) 

- _webapp_: disable debug logging by default ([#726](https://github.com/Devolutions/devolutions-gateway/issues/726)) ([27d70c9af4](https://github.com/Devolutions/devolutions-gateway/commit/27d70c9af44581567b78652b32b7a6e57da76e79)) 

  Remove console.logs and turn off debugwasm for IronRDP and IronVNC.

- _webapp_: UI issues in sidebar menu and web form ([#727](https://github.com/Devolutions/devolutions-gateway/issues/727)) ([6b605780c3](https://github.com/Devolutions/devolutions-gateway/commit/6b605780c3119c7e91b6e01db02d3c94e812a439)) 

- _dgw_: fix Linux issues with network scanner ([#715](https://github.com/Devolutions/devolutions-gateway/issues/715)) ([0c6f644724](https://github.com/Devolutions/devolutions-gateway/commit/0c6f6447247883cb125df6d568ebe37e3106451c)) 

- _webapp_: update SSH and Telnet packages ([#728](https://github.com/Devolutions/devolutions-gateway/issues/728)) ([5bc14ec9c7](https://github.com/Devolutions/devolutions-gateway/commit/5bc14ec9c7da9404dd9ec134af7a471c13525c9b)) 

  Fixes a bug when the hostname is incorrect where the connection to the Gateway was being lost, and close session elegantly.

### Documentation

- _pwsh_: update PSGallery tags ([#725](https://github.com/Devolutions/devolutions-gateway/issues/725)) ([edd9fcff6b](https://github.com/Devolutions/devolutions-gateway/commit/edd9fcff6bbdc51789b67b8efa440882c8ca5f0c)) 

## 2024.1.0 (2024-02-26)

### Features

- _dgw_: standalone web application V1 :tada:

- _installer_: new Windows installer built using WixSharp

- _pwsh_: add powershell user management with argon2 password hashing ([#658](https://github.com/Devolutions/devolutions-gateway/issues/658)) ([7157ad6082](https://github.com/Devolutions/devolutions-gateway/commit/7157ad608278278d63096297ae1d6c04b768a984)) 

- _installer_: add ngrok configuration support ([#669](https://github.com/Devolutions/devolutions-gateway/issues/669)) ([2caeabab2e](https://github.com/Devolutions/devolutions-gateway/commit/2caeabab2ed8e9827ce2507fa21dca81745d64c1)) 

- _dgw_: debug option to set the webapp path ([#663](https://github.com/Devolutions/devolutions-gateway/issues/663)) ([7da20760f1](https://github.com/Devolutions/devolutions-gateway/commit/7da20760f1e57772d5f95f19f86872131e4bf3c9)) 

  The `DGATEWAY_WEBAPP_PATH` env variable is conserved.
  A new stable and documented configuration key is added: `WebApp.StaticRootPath`.
  The environment variable will be checked first, then the key in the config file,
  and if nothing is specified, we fall back to a `webapp` folder along the executable.

- _dgw_: network scan HTTP API ([#689](https://github.com/Devolutions/devolutions-gateway/issues/689)) ([846f21d660](https://github.com/Devolutions/devolutions-gateway/commit/846f21d660db5e65341511c916cfd3a4ee15ad7f)) 

### Improvements

- _dgw_: use all resolved addresses when connecting ([#601](https://github.com/Devolutions/devolutions-gateway/issues/601)) ([fe4dc63e40](https://github.com/Devolutions/devolutions-gateway/commit/fe4dc63e409f1da1b0307b94af07bf2168ac0bbb)) ([DGW-125](https://devolutions.atlassian.net/browse/DGW-125)) 

  This patch ensures Devolutions Gateway does not immediately discard
  resolved addresses which are not emitted first by Tokio’s `lookup_host`.
  
  Typically, the first address is enough and there is no need to try
  subsequent ones. Therefore, it is not expected for this change to
  cause any additional latence in the the vast majority of the cases.
  However, just to be on the safe side and enable easier troubleshooting,
  a WARN-level log is emitted when failing at connecting to a resolved
  address. If latence were to be introduced by this patch, we can
  easily be made aware of the problem and investigate further (network
  configuration, etc).
  
  If this proves to be a problem in the future, we can add filtering
  options. For instance, on a network where IPv4 is not supported or
  disabled, we may want to filter out all the IPv4 addresses which may
  be resolved by the Devolutions Gateway.

- _dgw_: improve logs quality for JMUX proxy ([abaa7b23bb](https://github.com/Devolutions/devolutions-gateway/commit/abaa7b23bbe4cd753dcc6f089c978e3f154dab6a)) 

  Notably, status codes like ECONNRESET or ECONNABORTED are not
  considered anymore as actual errors, and will be logged accordingly.

- _dgw_: improve JMUX proxy error display in logs ([#666](https://github.com/Devolutions/devolutions-gateway/issues/666)) ([a42b9d6395](https://github.com/Devolutions/devolutions-gateway/commit/a42b9d63959583e8e7dc64e0f75199428e3343a0)) 

### Bug Fixes

- _dgw_: upgrade Windows store resolve error log ([#617](https://github.com/Devolutions/devolutions-gateway/issues/617)) ([4c4df605d0](https://github.com/Devolutions/devolutions-gateway/commit/4c4df605d0dfb6379bd2bcbbac3ae4034f740d9b)) 

  This can help with troubleshooting configuration problems with
  Windows system certificate store.

- _dgw_: better status code for unreachable KDC server ([#618](https://github.com/Devolutions/devolutions-gateway/issues/618)) ([d0cbd7f6db](https://github.com/Devolutions/devolutions-gateway/commit/d0cbd7f6dbd9aff097af3ae0fb986c6584ab0357)) 

- _dgw_: spurious warning when using a wildcard certificate ([#647](https://github.com/Devolutions/devolutions-gateway/issues/647)) ([b2244a9ab4](https://github.com/Devolutions/devolutions-gateway/commit/b2244a9ab46309c8ac1c3a93d584ca6e635c6645)) 

- _dgw_: ensure the hostname matches TLS certificate ([#648](https://github.com/Devolutions/devolutions-gateway/issues/648)) ([6ebee46634](https://github.com/Devolutions/devolutions-gateway/commit/6ebee466344a365f90a270d47c31145741b457f2)) 

  Warning logs are ignored at this point (logger not yet initialized),
  so it doesn’t really help. Since specifying a hostname not matching the
  TLS subject name is a configuration error, we now return an error upon
  loading the configuration.Log warnings are ignored at this point, so it
  doesn’t really help.

- _dgw_: better support for ngrok free plan ([#718](https://github.com/Devolutions/devolutions-gateway/issues/718)) ([dc58835e20](https://github.com/Devolutions/devolutions-gateway/commit/dc58835e203d598426a789051918c8dee818348c)) ([DGW-134](https://devolutions.atlassian.net/browse/DGW-134)) 

  Our installer is allowing the 0.0.0.0/0 CIDR by default because
  premium plans need the IP restrictions to be configured or just
  all external traffic. However this doesn’t play well with the free
  plan. This patch is using a dirty trick to detect the free plan
  and ignores the IP restriction configuration when it is detected.

### Build

- _dgw_: eliminate openssl link dependency on Linux ([#707](https://github.com/Devolutions/devolutions-gateway/issues/707)) ([8ffb181995](https://github.com/Devolutions/devolutions-gateway/commit/8ffb181995f49c205722cb9548e5e90372be2610)) 

## 2023.3.0 (2023-10-30)

### Features

- _pwsh_: add (Get|Set|Reset)-DGatewayConfigPath cmdlets ([#572](https://github.com/Devolutions/devolutions-gateway/issues/572)) ([d162015843](https://github.com/Devolutions/devolutions-gateway/commit/d162015843a34e933ae76110edb1a40b124c63df)) ([DGW-113](https://devolutions.atlassian.net/browse/DGW-113)) 

- _pwsh_: verbosity profile, ngrok tunnel configuration ([#577](https://github.com/Devolutions/devolutions-gateway/issues/577)) ([51c4d9cee3](https://github.com/Devolutions/devolutions-gateway/commit/51c4d9cee3c989fac19f37ee007abac97767c1ef)) ([DGW-112](https://devolutions.atlassian.net/browse/DGW-112))

- _dgw_: support for Windows Certificate Store ([#576](https://github.com/Devolutions/devolutions-gateway/issues/576)) ([913f9fad03](https://github.com/Devolutions/devolutions-gateway/commit/913f9fad030d46d7db2e5651008c19391e9c908c)) ([DGW-105](https://devolutions.atlassian.net/browse/DGW-105))

  New configuration keys:
  
  - `TlsCertificateSource`: Source for the TLS certificate (`External` or `System`).
  - `TlsCertificateSubjectName`: Subject name of the certificate.
  - `TlsCertificateStoreName`: Name of the System Certificate Store.
  - `TlsCertificateStoreLocation`: Location of the System Certificate Store.

- _pwsh_: add new TLS configuration options ([#581](https://github.com/Devolutions/devolutions-gateway/issues/581)) ([3c12469989](https://github.com/Devolutions/devolutions-gateway/commit/3c124699891472403d0f3b6c96d360304476ffba)) ([DGW-120](https://devolutions.atlassian.net/browse/DGW-120)) 

- _dgw_: support for PFX files ([#583](https://github.com/Devolutions/devolutions-gateway/issues/583)) ([9ab145d7ea](https://github.com/Devolutions/devolutions-gateway/commit/9ab145d7eaf800167d97620f372e67ae58b4dfdb)) ([DGW-121](https://devolutions.atlassian.net/browse/DGW-121)) 

  PFX files may now be specified in the `TlsCertificateFile` option.
  Furthermore, a new optional option is added: `TlsPrivateKeyPassword`.
  This option may be used when the PFX file is encrypted using a passkey.

### Improvements

- _dgw_: [**breaking**] adjust ngrok options ([#575](https://github.com/Devolutions/devolutions-gateway/issues/575)) ([c30de99d5b](https://github.com/Devolutions/devolutions-gateway/commit/c30de99d5b833dc876aca4197482297cb0fc134e)) 

  Some ngrok options are not making much sense for Devolutions Gateway
  and were removed:
  
  - PROXY protocol: we do not handle PROXY protocol in Devolutions Gateway
    and instead make use of Conn::peer_addr to find the original client IP.
  - Basic Authentication: we have our own way to handle the authentication
    using Json Web Tokens.
  - Schemes: only HTTPS should be used when exposing a Devolutions Gateway
    on internet.
  
  The `Authtoken` key was also renamed to `AuthToken` for readability.

### Documentation

- Update README.md + COOKBOOK.md ([#582](https://github.com/Devolutions/devolutions-gateway/issues/582)) ([4da466553e](https://github.com/Devolutions/devolutions-gateway/commit/4da466553e88da296752649646a0f5512d3ba7fd)) 

## 2023.2.4 (2023-10-16)

### Features

- _dgw_: new `VerbosityProfile` option ([#570](https://github.com/Devolutions/devolutions-gateway/issues/570)) ([969c42f7a7](https://github.com/Devolutions/devolutions-gateway/commit/969c42f7a75e66fe9cfd6d77ba365be58c842291)) 

  This adds a stable option to configure log verbosity.

### Improvements

- _dgw_: add support for more X.509 cert PEM labels ([#519](https://github.com/Devolutions/devolutions-gateway/issues/519)) ([67e9a483a2](https://github.com/Devolutions/devolutions-gateway/commit/67e9a483a26a45020da066fbad080f25944b1d82)) 

  Devolutions Gateway will now recognize `X509 CERTIFICATE` and
  `TRUSTED CERTIFICATE` as valid PEM labels for X.509 certificates.

- _dgw_: more trace records for RDP extension ([#518](https://github.com/Devolutions/devolutions-gateway/issues/518)) ([84134481f2](https://github.com/Devolutions/devolutions-gateway/commit/84134481f2c36502d1cfee948eaf0c9d2ca327cd)) 

  This will help when troubleshooting web client issues.

- _dgw_: improve logs quality ([#557](https://github.com/Devolutions/devolutions-gateway/issues/557)) ([fb1ffd07f7](https://github.com/Devolutions/devolutions-gateway/commit/fb1ffd07f7e0e814e61436d5667eb02e389bcfe0)) ([#528](https://github.com/Devolutions/devolutions-gateway/issues/528)) ([433e25382e](https://github.com/Devolutions/devolutions-gateway/commit/433e25382edcd99ea2de9a1a0c4fe099463fc85c)) 

  - Records additional info on running sessions
  - Improves file rotation

### Bug Fixes

- _dgw_: proper timeout for HTTP listeners ([#561](https://github.com/Devolutions/devolutions-gateway/issues/561)) ([90a0725651](https://github.com/Devolutions/devolutions-gateway/commit/90a0725651587cbbf51c8b53d9465f0a2243e2ce)) 

- _dgw_: shutdown streams gracefully after forwarding ([#562](https://github.com/Devolutions/devolutions-gateway/issues/562)) ([6902137ad8](https://github.com/Devolutions/devolutions-gateway/commit/6902137ad80bdfaa11718829d570125f53985128)) 

### Build

- Update Rust toolchain to 1.73.0 ([#560](https://github.com/Devolutions/devolutions-gateway/issues/560)) ([375ec71cf9](https://github.com/Devolutions/devolutions-gateway/commit/375ec71cf91fdf1b996f74b17dfbd2ace42b53e0)) 

## 2023.2.3 (2023-08-15)

### Bug Fixes

- _dgw_: error 500 when recording folder is missing ([#502](https://github.com/Devolutions/devolutions-gateway/issues/502)) ([3b1992e647](https://github.com/Devolutions/devolutions-gateway/commit/3b1992e647bc2b3b17fc328df091956766f8fdfe)) ([DGW-99](https://devolutions.atlassian.net/browse/DGW-99)) 

  When listing the recordings, if the recording directory does not exist,
  it means that there is no recording yet (and the folder will be created
  later). However, Devolutions Gateway is attempting to read this folder
  anyway and the HTTP error 500 (Internal Server Error) is returned. This
  patch fixes this by returning an empty list as appropriate.

- _dgw_: typo in TLS forward route ([#510](https://github.com/Devolutions/devolutions-gateway/issues/510)) ([7cea3c055a](https://github.com/Devolutions/devolutions-gateway/commit/7cea3c055ade2a86aaa76ac6fe534d9fe0ecd1a1)) ([DGW-102](https://devolutions.atlassian.net/browse/DGW-102)) 

  The name of the endpoint was wrong, and thus /jet/fwd/tls was
  returning the 404 Not Found status.
  Furthermore, the `with_tls` option was not properly set.

### Documentation

- _dgw_: stabilize `RecordingPath` and `Ngrok` options ([#489](https://github.com/Devolutions/devolutions-gateway/issues/489)) ([013569884e](https://github.com/Devolutions/devolutions-gateway/commit/013569884ef4b86f62331ba725c6b6f5e6574220)) 

## 2023.2.2 (2023-06-27)

### Features

- _pwsh_: initial devolutions gateway updater tool ([#472](https://github.com/Devolutions/devolutions-gateway/issues/472)) ([d1f5e2053f](https://github.com/Devolutions/devolutions-gateway/commit/d1f5e2053fb001d80c569ab8be10c45e71fecfa7)) 

### Improvements

- _dgw_: durations in seconds in ngrok config ([#485](https://github.com/Devolutions/devolutions-gateway/issues/485))

  Previously, a Duration was deserialized from a string
  using the `humantime_serde` crate. With this patch, the duration
  is specified in seconds using an integer.

  In other words, this code:
  ```rust
  #[serde(default, skip_serializing_if = "Option::is_none", with = "humantime_serde")]
  pub heartbeat_interval: Option<Duration>,
  ```

  Is changed into this:
  ```rust
  #[serde(skip_serializing_if = "Option::is_none")]
  pub heartbeat_interval: Option<u64>,
  ```

- _dgw_: make Ngrok listeners appear in configuration diagnostic ([#485](https://github.com/Devolutions/devolutions-gateway/issues/485))

### Bug Fixes

- _dgw_: truncated payload after PCB reading ([#483](https://github.com/Devolutions/devolutions-gateway/issues/483)) ([875967f15b](https://github.com/Devolutions/devolutions-gateway/commit/875967f15bb3577e3ce211def9f8d42df3776b0e)) ([DGW-97](https://devolutions.atlassian.net/browse/DGW-97)) 

  Too many bytes are consumed when PCB string is missing the
  null-terminator.
  
  Indeed, until now the number of bytes to consume was found by computing
  the size of the previously decoded PCB when re-encoded.
  IronRDP will always encode PCB string with a null-terminator (just like
  mstcs client). This is generally correct, but will cause payload
  truncation when the received PCB string did not originally contain
  the null-terminator.
  
  This patch is changing this. The "cursor API" is used instead, and
  cursor position after reading the PCB can be used to find the number of
  bytes actually read (even if re-encoding the PDU would give a different
  result).

## 2023.2.1 (2023-06-09)

### Improvements

- _jetsocat_: JETSOCAT_LOG instead of RUST_LOG ([db06a3d32](https://github.com/Devolutions/devolutions-gateway/commit/db06a3d32461d9dc4b386538ba61432492a4f277))

### Bug Fixes

- _jetsocat / dgw_: ignore case for hosts and schemes ([6666623219](https://github.com/Devolutions/devolutions-gateway/commit/6666623219a39117bc46f4128910f12b7e4407cf)) 

  Case is irrelevant when comparing hostnames and schemes.
  Note: using eq_ignore_ascii_case is okay because we don’t
  really expect unicode in such context.

- _dgw_: KDC proxy auth using token in path ([2173ecec4d](https://github.com/Devolutions/devolutions-gateway/commit/2173ecec4d86818c8850559a7b7bf40a47877f26)) ([DGW-94](https://devolutions.atlassian.net/browse/DGW-94))

## 2023.2.0 (2023-05-31)

### Features

- _dgw_: `/jet/jrec` endpoint for session recording ([#404](https://github.com/Devolutions/devolutions-gateway/issues/404)) ([bbc0c41941](https://github.com/Devolutions/devolutions-gateway/commit/bbc0c41941798ae06eed7de26f1f5cee51363d66)) ([DGW-64](https://devolutions.atlassian.net/browse/DGW-64)) ([#408](https://github.com/Devolutions/devolutions-gateway/issues/408)) ([51355a1ac4](https://github.com/Devolutions/devolutions-gateway/commit/51355a1ac4bac02775aa7e4f7080c09991958978)) ([#410](https://github.com/Devolutions/devolutions-gateway/issues/410)) ([8a28a44d5d](https://github.com/Devolutions/devolutions-gateway/commit/8a28a44d5d3955f5212542a6185b695dc5090300)) ([#417](https://github.com/Devolutions/devolutions-gateway/issues/417)) ([56578f8785](https://github.com/Devolutions/devolutions-gateway/commit/56578f87850d1df26cd839b428ced0c41ff3b902)) ([1816b9586f](https://github.com/Devolutions/devolutions-gateway/commit/1816b9586f71076aea182703d78b177bebd273dd))

  Adds new JREC token type for session recording.
  Adds new `jet_rft` (recording file type) private claim.
  Handles `/jet/jrec` route for WSS to file streaming.

- _dgw_: `/jet/heartbeat` endpoint ([#406](https://github.com/Devolutions/devolutions-gateway/issues/406)) ([605d3871de](https://github.com/Devolutions/devolutions-gateway/commit/605d3871de7a744a8fa2449479e50b12841828e8)) 

  The `/jet/heartbeat` endpoint requires a scope token for the
  "gateway.heartbeat.read" scope. It is very similar to `/jet/health`, but
  returns additional information that should not be publicly available
  such as the current number of running sessions.

- _dgw_: `/jet/jrec/list` endpoint ([#412](https://github.com/Devolutions/devolutions-gateway/issues/412)) ([332c86fc5e](https://github.com/Devolutions/devolutions-gateway/commit/332c86fc5effefab1718d10a3cfe6bb52aba178a)) 

- _dgw_: `/jet/jrec/pull/{id}/{filename}` endpoint ([#416](https://github.com/Devolutions/devolutions-gateway/issues/416)) ([8187f8bb2e](https://github.com/Devolutions/devolutions-gateway/commit/8187f8bb2ee9af4ba3c6c216a1bd71a863faf028)) ([#431](https://github.com/Devolutions/devolutions-gateway/issues/431)) ([66dc4e3009](https://github.com/Devolutions/devolutions-gateway/commit/66dc4e3009e8355faf6bf61aee364c7df73a9b7a))

  Recording files can be fetched using this new endpoint and a
  JREC token with the `jet_rop` operation set to `pull`.

- _dgw_: ngrok tunnel support ([711164010a](https://github.com/Devolutions/devolutions-gateway/commit/711164010a6660f2946efb99a24ccb1a4cd47ba1)) ([9e29a1d3ce](https://github.com/Devolutions/devolutions-gateway/commit/9e29a1d3cea8182ca0343a45fed0a5e6d5d93196))

- _dgw_: add ldap, ldaps application protocols ([#432](https://github.com/Devolutions/devolutions-gateway/issues/432)) ([bdb34ef27e](https://github.com/Devolutions/devolutions-gateway/commit/bdb34ef27ed39253a3893c1d07852b67f02b8b3b)) 

- _dgw_: add known application protocol "tunnel" ([c3142870f2](https://github.com/Devolutions/devolutions-gateway/commit/c3142870f2ec4ab3bfced9fab3f6cee7c6869bab)) ([ARC-142](https://devolutions.atlassian.net/browse/ARC-142)) 

  This is known as Devolutions Gateway Tunnel on RDM side.

### Improvements

- _dgw_: [**breaking**] move `jet/{tcp,tls}` endpoints under `/jet/fwd` (#407)

  That is:

  - `/jet/tcp` → `/jet/fwd/tcp`
  - `/jet/tls` → `/jet/fwd/tls`

  This is a breaking change, but these routes were not yet used by any other Devolutions product
  until `2023.2.x` releases, so it is safe to change this at this point.

- _jetsocat_: default port in WebSocket URLs ([#413](https://github.com/Devolutions/devolutions-gateway/issues/413)) ([354e097d4e](https://github.com/Devolutions/devolutions-gateway/commit/354e097d4e0085f151b6228a458841a012c55b3c)) 

  With this change, port may be omitted from the WebSocket URL.
  In such case, the default port will be used (either 80 or 443).

- _dgw_: log version on start ([#414](https://github.com/Devolutions/devolutions-gateway/issues/414)) ([7391114a4d](https://github.com/Devolutions/devolutions-gateway/commit/7391114a4dd1d8b654a290df5d4a9f3f03c00c77)) 

  Useful when troubleshooting issues using user’s logs.

- _dgw_: improve HTTP error reporting ([#415](https://github.com/Devolutions/devolutions-gateway/issues/415)) ([ad19a2fa7c](https://github.com/Devolutions/devolutions-gateway/commit/ad19a2fa7cba97a1d4187c003907aa339ea3b5cb)) 

- _pwsh_: use .NET 6 RSA APIs when available ([#435](https://github.com/Devolutions/devolutions-gateway/issues/435)) ([974d8ee1da](https://github.com/Devolutions/devolutions-gateway/commit/974d8ee1da05014e8304835db3fce8df77c98fe1)) 

  Use .NET 6 RSA public/private key APIs when available.

- _dgw_: graceful shutdown ([ef1d12d468](https://github.com/Devolutions/devolutions-gateway/commit/ef1d12d4680107bc7e055234b45d4f7a6e73c096)) 

- _dgw_: do not enforce scheme in `/jet/fwd` routes ([#430](https://github.com/Devolutions/devolutions-gateway/issues/430)) ([54e467f803](https://github.com/Devolutions/devolutions-gateway/commit/54e467f803d94d348aa8b17f6ed6a7ad4a8694ba)) 

  This was inconsistent with other routes such as `/jet/jmux` where
  `dst_hst` will have the `http` or `https` scheme, but this is
  simply used as a filter policy and Devolutions Gateway will not
  wrap the stream further into an "`https` protocol layer".
  
  Instead, we rely on the requested URI to choose between plain TCP
  and TLS wrapping at proxy level (i.e.: `/jet/fwd/tcp` vs `/jet/fwd/tls`).

### Performance

- _dgw_: re-use TLS client config ([#433](https://github.com/Devolutions/devolutions-gateway/issues/433)) ([b6ebb01aad](https://github.com/Devolutions/devolutions-gateway/commit/b6ebb01aadb398de1ca815d1adee140d4bca3521)) 

  As of rustls 0.21, it’s possible to disable the TLS resumption that is
  not supported by some services such as CredSSP.
  
  This allow us to reuse the same TLS client config and connector for
  all proxy-based TLS connections.
  (TlsConnector is just a wrapper around the config providing the
  `connect` method.)
  
  > Making one of these can be expensive, and should be once per process
  > rather than once per connection.
  
  [source](https://docs.rs/rustls/0.21.1/rustls/client/struct.ClientConfig.html)

### Bug Fixes

- _jetsocat_: gracefully handle invalid native root certificates

  In `tokio-tungstenite` crate, the `rustls::RootCertStore::add` method was used
  to add all the root certificates found by `rustls_native_certs` crate.
  This is a problem when an ancient or invalid certificate is present
  in the native root store. `rustls` documentation says the following:

  > This is suitable for a small set of root certificates that
  > are expected to parse successfully. For large collections of
  > roots (for example from a system store) it is expected that
  > some of them might not be valid according to the rules `rustls`
  > implements. As long as a relatively limited number of certificates
  > are affected, this should not be a cause for concern. Use
  > `RootCertStore::add_parsable_certificates` in order to add as many
  > valid roots as possible and to understand how many certificates have
  > been diagnosed as malformed.

  It has been updated to use `RootCertStore::add_parsable_certificates`
  instead for maximal compability with system store.

  > Parse the given DER-encoded certificates and add all that can be
  > parsed in a best-effort fashion.
  >
  > This is because large collections of root certificates often include
  > ancient or syntactically invalid certificates.

## 2023.1.3 (2023-03-16)

### Bug Fixes

- _installer_: fix command execution and add validation ([#401](https://github.com/Devolutions/devolutions-gateway/issues/401)) ([456f802962](https://github.com/Devolutions/devolutions-gateway/commit/456f802962a6ce1279e45f2e119eb1fa335edf40)) ([DGW-84](https://devolutions.atlassian.net/browse/DGW-84))

### Features

- _dgw_: WebSocket-TCP endpoint (/jet/tcp) ([#399](https://github.com/Devolutions/devolutions-gateway/issues/399)) ([265f0dbe3f](https://github.com/Devolutions/devolutions-gateway/commit/265f0dbe3f20132a214d68c790aecd525a3828f2)) ([DGW-82](https://devolutions.atlassian.net/browse/DGW-82)) 

- _dgw_: WebSocket-TLS endpoint (/jet/tls) ([#400](https://github.com/Devolutions/devolutions-gateway/issues/400)) ([46368f6d43](https://github.com/Devolutions/devolutions-gateway/commit/46368f6d43bd83177a8f983229e6a17eb6684c53)) ([DGW-83](https://devolutions.atlassian.net/browse/DGW-83)) 

## 2023.1.2 (2023-03-13)

### Improvements

- _dgw_: size-based log rotation ([#393](https://github.com/Devolutions/devolutions-gateway/issues/393)) ([e3acafcfcd](https://github.com/Devolutions/devolutions-gateway/commit/e3acafcfcd323af09b3b596c7d3cf1785db5d6d5)) ([DGW-34](https://devolutions.atlassian.net/browse/DGW-34)) 

  Set a maximum size of 3 MB for each file and a maximum of 10 log files.
  With this change, Devolutions Gateway should never consume more than 30 MB for its logs.

- _pwsh_: sort certification chain from leaf to root ([#394](https://github.com/Devolutions/devolutions-gateway/issues/394)) ([f7ff93c6df](https://github.com/Devolutions/devolutions-gateway/commit/f7ff93c6dfeccf34792eab5e5af3db0dce70330b)) ([DGW-80](https://devolutions.atlassian.net/browse/DGW-80)) 

- _installer_: improved error handling in Windows installer ([#397](https://github.com/Devolutions/devolutions-gateway/issues/397)) ([2766e5fffe](https://github.com/Devolutions/devolutions-gateway/commit/2766e5fffedc6ddf200faedfd90422352c045b8e)) ([DGW-78](https://devolutions.atlassian.net/browse/DGW-78))

  PowerShell configuration commands are now executed as custom actions instead of WixSilentExec.
  Errors are tracked and, if the installer is running with UI, an appropriate error message is shown to the user.

  PowerShell command output is redirected to a temporary file; in the case of an error we provide the user the path to that file.
  A general command execution error will display a string error value. 

  Custom actions are refactored slightly for consistency and readability:
  
  - Internal functions now only return `void`, `BOOL`, or `HRESULT` where possible. Errors are always handled as `HRESULT` and other results (e.g. Win32 error codes, `LSTATUS`, null references) are converted to `HRESULT` and handled with the different WiX macros (e.g. `ExitOnWin32Error`).
  - Consolidate on `WixGetProperty` instead of `MsiGetProperty` and be careful to release the resulting strings (`ReleaseStr`)
  - Consolidate on `nullptr` instead of `NULL`

- _installer_: rollback on error in Windows installer ([#397](https://github.com/Devolutions/devolutions-gateway/issues/397)) ([2766e5fffe](https://github.com/Devolutions/devolutions-gateway/commit/2766e5fffedc6ddf200faedfd90422352c045b8e)) ([DGW-76](https://devolutions.atlassian.net/browse/DGW-76))

  For first time installs, if the installation fails, files that may have been created by the configuration process are cleaned up.

## 2023.1.1 (2023-02-22)

### Improvements

- _dgw_: better TLS leaf certificate public key extracting ([#390](https://github.com/Devolutions/devolutions-gateway/pull/390)) ([a4dec08e23](https://github.com/Devolutions/devolutions-gateway/commit/a4dec08e23354a5f2bff2a31c719d8084a88da82)) 

  Use `x509-cert` crate to extract the public key from the leaf
  TLS certificate. `x509-cert` supports more certificates.

### Build

- Update dependencies ([ef1e889bac](https://github.com/Devolutions/devolutions-gateway/commit/ef1e889bac8b1e19db0e619f9c390b32d48f3afe)) 

- _jetsocat_: set execute permission in binary ([#388](https://github.com/Devolutions/devolutions-gateway/issues/388)) ([e08fd2300c](https://github.com/Devolutions/devolutions-gateway/commit/e08fd2300c7fddf9c1648847b7a26b36cc23f688)) 

## 2023.1.0 (2023-02-14)

### Features

- _dgw_: clean path PDU extension for RDP ([3bc0643818](https://github.com/Devolutions/devolutions-gateway/commit/3bc06438188920983833d6a58088a5598c4fe130)) ([ARC-109](https://devolutions.atlassian.net/browse/ARC-109))

- _installer_: show *.cer when browsing for certificate files ([#383](https://github.com/Devolutions/devolutions-gateway/issues/383)) ([2de4a3880d](https://github.com/Devolutions/devolutions-gateway/commit/2de4a3880dd86660e4d1ddceeb8f2c9baef1669a))

  .cer is another popular extension for certificate files.

- _jetsocat_: file-based pipes ([#385](https://github.com/Devolutions/devolutions-gateway/issues/385)) ([62394d3b48](https://github.com/Devolutions/devolutions-gateway/commit/62394d3b480a5166d81060c82b30dd18c61782ea))

  - `write-file://<PATH>`: write file at the specified location
  - `read-file://<PATH>`: read wile at the specified location

- _dgw_: add service version to health check JSON response ([d9f5472120](https://github.com/Devolutions/devolutions-gateway/commit/d9f5472120b87bcd8e3e1d356a435b0b1061c2cd))

### Bug Fixes

- _jetsocat_: use rustls-native-certs on macOS and Linux ([#382](https://github.com/Devolutions/devolutions-gateway/issues/382)) ([7305ce42be](https://github.com/Devolutions/devolutions-gateway/commit/7305ce42befcc0be6ce36928ad3533310cf36768))

  Let rustls use the platform’s native certificate store.

### Build

- Update Rust toolchain to 1.67.0 ([f581e9bdc7](https://github.com/Devolutions/devolutions-gateway/commit/f581e9bdc7fa91377603443da48d22939661e470))

- _jetsocat_: enable hardened runtime on macOS ([#378](https://github.com/Devolutions/devolutions-gateway/issues/378)) ([84b5c33b47](https://github.com/Devolutions/devolutions-gateway/commit/84b5c33b47a6599fe7a2aaabb6393175fe66906b))

## 2022.3.4 (2023-01-16)

### Bug Fixes

- _pwsh_: nil UUID when creating an empty DGatewayConfig ([#372](https://github.com/Devolutions/devolutions-gateway/issues/372)) ([370ed02947](https://github.com/Devolutions/devolutions-gateway/commit/370ed0294791fb9198e0c078ed984d4aa0fa165b)) ([DGW-73](https://devolutions.atlassian.net/browse/DGW-73))

  Without this patch, the nil UUID is used as the "missing" value instead of $null.

- _installer_: ensure default config on install, properly set access URI host ([a506c871ee](https://github.com/Devolutions/devolutions-gateway/commit/a506c871eeb5f8875fbce3314c80b51695490903)) ([DGW-72](https://devolutions.atlassian.net/browse/DGW-72))

  Ensures a default config is created using the Devolutions Gateway binary before applying "Configure now".

- _installer_: avoid Unicode char literals ([#376](https://github.com/Devolutions/devolutions-gateway/issues/376)) ([8d94f94b81](https://github.com/Devolutions/devolutions-gateway/commit/8d94f94b81a7f01840063d08664460a2e6df4e5c)) ([DGW-74](https://devolutions.atlassian.net/browse/DGW-74))

  Unicode character literals in source files can be problematic, depending on the editor and encoding.
  Instead, avoid the issue by masking the character with an asterisk instead of a Unicode "bullet".

### Build

- Update Rust toolchain to 1.66 ([561dcbbc46](https://github.com/Devolutions/devolutions-gateway/commit/561dcbbc4609559a42d4d4a96fc251c3f6bc813e)) 

### Documentation

- _pwsh_: fix links in PowerShell module manifest ([#369](https://github.com/Devolutions/devolutions-gateway/issues/369)) ([03e26cbbca](https://github.com/Devolutions/devolutions-gateway/commit/03e26cbbca0972bd64b60f61090e9611241b22b4)) 

### Features

- _dgw_: add Telnet protocol variant ([b89d553095](https://github.com/Devolutions/devolutions-gateway/commit/b89d5530952bb49e052f616ef0a7a96b97e74ae8)) ([DGW-70](https://devolutions.atlassian.net/browse/DGW-70))

  This change is making possible to omit the port in the target host
  field. The Telnet default port will be inferred as appropriate.

## 2022.3.3 (2022-12-12)

### Improvements

- _dgw_: set default TCP port to 8181 ([#364](https://github.com/Devolutions/devolutions-gateway/issues/364)) ([9df3a0e6d0](https://github.com/Devolutions/devolutions-gateway/commit/9df3a0e6d0b675043b1d4fcd46848701d03e27c1)) ([DGW-66](https://devolutions.atlassian.net/browse/DGW-66))

- Normalize file extensions ([#367](https://github.com/Devolutions/devolutions-gateway/issues/367)) ([5d26d7338f](https://github.com/Devolutions/devolutions-gateway/commit/5d26d7338fad9bbb5acfb6f267f7ae6a1051ca42)) ([DGW-67](https://devolutions.atlassian.net/browse/DGW-67))

  By convention:

  - .pem -> public key
  - .key -> private key
  - .crt -> certificate

  Note that this is merely a convention, not a standard, and file openers
  should be able to select a .key file when choosing a public key (through
  the drop-down menu typically)

- _installer_: start the Gateway service at install time ([#363](https://github.com/Devolutions/devolutions-gateway/issues/363)) ([b07ccd4ed9](https://github.com/Devolutions/devolutions-gateway/commit/b07ccd4ed9b9beabeb3fcac803705cc4d74837fe))

### Bug Fixes

- _dgw_: Accept header parsing in health route ([#366](https://github.com/Devolutions/devolutions-gateway/issues/366)) ([136cfb040b](https://github.com/Devolutions/devolutions-gateway/commit/136cfb040b72ae09a26e9bc470a4767222154cbf)) ([DGW-68](https://devolutions.atlassian.net/browse/DGW-68))

## 2022.3.2 (2022-11-25)

### Improvements

- _installer_: install service as "Local Service" again (fewer permissions) ([#353](https://github.com/Devolutions/devolutions-gateway/pull/353), [#354](https://github.com/Devolutions/devolutions-gateway/pull/354))
- _jetsocat_: automatically clean old log files ([#346](https://github.com/Devolutions/devolutions-gateway/pull/346)) ([d0325307e7](https://github.com/Devolutions/devolutions-gateway/commit/d0325307e7c5c8d38b05ebf5218729e0d21795a2))
- _dgw_: IPv6 support ([#350](https://github.com/Devolutions/devolutions-gateway/pull/350)) ([d591085a69](https://github.com/Devolutions/devolutions-gateway/commit/d591085a6974f1a9c59bf66a094a09cd3d4d9f3e))
- _dgw_: support for full TLS certificate chain ([#359](https://github.com/Devolutions/devolutions-gateway/pull/359)) ([ee1f560fd5](https://github.com/Devolutions/devolutions-gateway/commit/ee1f560fd534fd19d5704da96f0138be0247abc8))

### Features

- _installer_: enable configuration of Devolutions Gateway via installer UI on Windows ([#348](https://github.com/Devolutions/devolutions-gateway/pull/348)) ([6392ed9f86](https://github.com/Devolutions/devolutions-gateway/commit/6392ed9f860e3df80adca1709bf8fda2b43d6035))

### Build

- _dgw_: disable sogar ([#355](https://github.com/Devolutions/devolutions-gateway/pull/355)) ([90d57ac4d9](https://github.com/Devolutions/devolutions-gateway/commit/90d57ac4d9d108f7196609e34d7802ecd7e8160f))

## 2022.3.1 (2022-10-03)

### Improvements

- _dgw_: improve CLI output ([#338](https://github.com/Devolutions/devolutions-gateway/pull/338)) ([d7bd9dc67c](https://github.com/Devolutions/devolutions-gateway/commit/d7bd9dc67c25dc7b67d1f10d8ce77290ec32186a))

### Features

- _dgw_: extend subkey capabilities to KDC tokens ([#334](https://github.com/Devolutions/devolutions-gateway/pull/334)) ([cdc53d0e98](https://github.com/Devolutions/devolutions-gateway/commit/cdc53d0e989b091800f02489d2ce4d5ce9763ac1))

  With this change, a subkey is allowed to sign a short-lived KDC token.

## 2022.3.0 (2022-09-21)

### Bug Fixes

- _dgw_: revert `service as "Local Service"` ([c4f8d24d5d](https://github.com/Devolutions/devolutions-gateway/commit/c4f8d24d5d3599ce7cfa73d0c3169b65296b65f7)) 

- _dgw_: Content-Type header present twice for Json responses ([#315](https://github.com/Devolutions/devolutions-gateway/pull/315)) ([c0976d85f3](https://github.com/Devolutions/devolutions-gateway/commit/c0976d85f3e0bc344cc2c7e3f97d527b343493ac)) 

  Indeed, `Content-Type` is a "singleton field": a single member is anticipated as the field value.
  
  RFC9110 says:
  
  > Although Content-Type is defined as a singleton field,
  > it is sometimes incorrectly generated multiple times,
  > resulting in a combined field value that appears to be a list.
  > Recipients often attempt to handle this error by using
  > the last syntactically valid member of the list, leading to
  > potential interoperability and security issues if different
  > implementations have different error handling behaviors.

- _jmux-proxy_: properly cancel proxy task ([#327](https://github.com/Devolutions/devolutions-gateway/pull/327)) ([f62143eb4a](https://github.com/Devolutions/devolutions-gateway/commit/f62143eb4abeef104477cabfb1380573c5f0cceb)) 

  Previously, JMUX proxy task wasn't properly shut down because tokio
  tasks are detached by default (similar to `std::thread::spawn`). This
  adds a helper wrapper to explicitely specify whether a task should be
  joined or detached.

### Features

- OpenAPI document and auto-generated C# and TypeScript clients

- _dgw_: retrieve KDC token from the path ([f9b66c11f5](https://github.com/Devolutions/devolutions-gateway/commit/f9b66c11f57028a54bbce22be443e07736d6890b)) 

- _dgw_: subkey tokens ([#287](https://github.com/Devolutions/devolutions-gateway/pull/287)) ([bebee0ed59](https://github.com/Devolutions/devolutions-gateway/commit/bebee0ed59cf0d150259f061c95e5d0c47eaa7bf)) 

- _dgw_: support for CORS calls ([#288](https://github.com/Devolutions/devolutions-gateway/pull/288)) ([388b1f6efb](https://github.com/Devolutions/devolutions-gateway/commit/388b1f6efb1f333bf0e7d6af4e6d43445914951c)) 

- _dgw_: expose gateway ID in configuration endpoint ([f15d33a072](https://github.com/Devolutions/devolutions-gateway/commit/f15d33a072cbcf534d56331b18294adf6315ea1d)) 

- _dgw_: add general claim `jet_gw_id` ([#293](https://github.com/Devolutions/devolutions-gateway/pull/293)) ([7a22ea1d0d](https://github.com/Devolutions/devolutions-gateway/commit/7a22ea1d0d2011ca83a4162d569ee78aa25d1dc0)) 

  When this claim is specified, a given token can only be used on a Gateway with the very same ID.

- _dgw_: wildcard scope tokens ([#294](https://github.com/Devolutions/devolutions-gateway/pull/294)) ([1c98c151f9](https://github.com/Devolutions/devolutions-gateway/commit/1c98c151f93179a84873c74eba369bac3827410e)) 

- _dgw_: config pushing endpoint ([8ff1ebed0d](https://github.com/Devolutions/devolutions-gateway/commit/8ff1ebed0dc5c91180eeeba55ec1adf3ff803143)) 

- _dgw_: lossless and simpler config DTO ([ba6830144d](https://github.com/Devolutions/devolutions-gateway/commit/ba6830144dd4f1bf4e1da9a84a0580d13aeb93b8)) 

- _dgw_: subscriber API ([a80282ebd7](https://github.com/Devolutions/devolutions-gateway/commit/a80282ebd71992ee7ee32e90e2943e836c9985ba)) 

- _dgw_: add --config-init-only cli option ([89cd2b775e](https://github.com/Devolutions/devolutions-gateway/commit/89cd2b775e6a39b3b6d8da51ba8f2ea6ac27b720)) 

- _dgw_: limit JMUX wildcard addresses ([#302](https://github.com/Devolutions/devolutions-gateway/pull/302)) ([8a95130e51](https://github.com/Devolutions/devolutions-gateway/commit/8a95130e515d5625d76d1cb699c7b12d402b0266)) 

  The same port must be used.

- _dgw_: `jet/health` endpoint now returns Gateway identity

  The `Accept` HTTP header must be set to `application/json` for this.

- _powershell_: update module ([71e15a4d52](https://github.com/Devolutions/devolutions-gateway/commit/71e15a4d52c876a7ca35fcf8794ded6e4f624eca)) 

  - Deprecate `PrivateKeyFile` and `CertificateFile` in favor of
  `TlsPrivateKeyFile` and `TlsCertificateFile`.  This change is backward
  compatible (older naming are recognized by cmdlets).
  
  - Add `Id`, `Subscriber` and `SubProvisionerPublicKey` to config class.
  
  - Allow `Set-DGatewayConfig` to set `Id`, `Subscriber` and
  `SubProvisionerPublicKey` values.

- _dgw_: forced session termination support ([16c119b025](https://github.com/Devolutions/devolutions-gateway/commit/16c119b025620e5ebd3a9a2e877a9aab8533abba)) 

  This adds the endpoint `POST /jet/session/<id>/terminate`.
  This is similar to what we had back in Wayk Bastion except it’s not P2P.

- _dgw_: maximum session lifetime enforcing ([9b801624fc](https://github.com/Devolutions/devolutions-gateway/commit/9b801624fc4eeaef34da822287f4ee814d9e63e6)) 

  This adds a new claim `jet_ttl` specifying the maximum lifetime for a
  given session. Devolutions Gateway will kill the session if it is still
  running after the deadline.

- _jetsocat_: HTTP proxy listener ([04bd6da206](https://github.com/Devolutions/devolutions-gateway/commit/04bd6da206b71b130f8b535804b94771dcdd5f4f)) 

  HTTP proxy listener now handles both HTTPS (tunneling) proxy requests
  and HTTP (regular forwarding).

### Security

- _dgw_: Smaller token reuse interval for RDP sessions ([832d00b6c1](https://github.com/Devolutions/devolutions-gateway/commit/832d00b6c10680a50faa0e77c2db27a86f798741)) 

  With this change, we do not allow reuse for RDP sessions more than a few
  seconds following the previous use. The interval is 10 seconds which is
  expected to give plenty of time to RDP handshake and negotiations. Once
  this interval is exceeded, we consider the RDP session is fully started
  and the same token can't be reused anymore.
  
  Two reasons why this is beneficial:
  
  - Security wise: the reuse interval is considerably shortened
  - Feature wise: more efficient forced RDP session termination
  
  Regarding the second point: Windows’ mstsc will keep alive the session
  by re-opening it immediately. Because we allow token reuse in a limited
  fashion for RDP, as long as the association token is not expired,
  the terminate action has effectively no visible effect (besides that
  multiple sessions occurred). Reducing the reuse interval greatly
  improves the situation.

## 2022.2.2 (2022-06-14)

- Update dependencies with CVE reports

- *pwsh*: update token generation cmdlet

- *dgw*: remove unused `/jet/sessions/count` route

- *dgw*: lossless unknown application strings

  With this change, unknown application protocols will display session information as well.
  Previously, any unknown value was just treated as the "unknown" string.

## 2022.2.1 (2022-05-30)

- Migrate logging infrastructure to `tracing`

- *dgw*: duplicate `/jmux` and `/KdcProxy` endpoints under `/jet`

- *dgw*: log files are now rotated on a daily basis (old log files are deleted automatically)

- *dgw*: new `LogDirective` config option

- *dgw*: downgrade health route logs to debug level

- *dgw*: JMUX filtering through claims (`*` is used to generate an "allow all" rule)

- *dgw*: optional application protocol claim in JMUX tokens to find good default ports

- *dgw*: PowerShell via SSH application protocol has been renamed from `pwsh` to `ssh-pwsh`

- *dgw*: new known application protocols

  - PowerShell via WinRM (`winrm-http-pwsh`, `winrm-https-pwsh`)
  - VNC (`vnc`)
  - SCP (`scp`)
  - HTTP (`http`)
  - HTTPS (`https`)

- *jetsocat*: process watcher option (`--watch-parent`, `--watch-process`)

- *jetsocat*: pipe timeout option (`--pipe-timeout`)

- *jetsocat*: HTTP(S) tunneling (proxy) listener for JMUX proxy (`http-listen://<BINDING_ADDRESS>`)

## 2022.1.1 (2022-03-09)

- `diagnostics/configuration` endpoint now also returns Gateway's version

- New `diagnostics/clock` endpoint to troubleshoot clock drift

- Initial KDC proxy implementation

- Windows installer (MSI) now installs Gateway service as "Local Service" (fewer permissions)

## 2021.1.7 (2021-12-07)

- JMUX multiplexing protocol implementation for `jetsocat` and gateway server

- Improve various startup validations and diagnostics

- Support for generic plain TCP forwarding (e.g.: raw `SSH` forwarding)

  This requires sending a preconnection PDU containing an appropriate token

- Duplicate root HTTP endpoints under /jet (this help simplifying routing configurations)

- Support for alternative hosts to try in successive order

- Token reuse mitigation based on IP address (RDP protocol requires to connect multiple times
  and previously used token can't just be rejected)

## 2021.1.6 (2021-08-11)

- `jetsocat` now builds for Apple Silicon (aarch64-apple-darwin)

- Update SOGAR and replace sogar-cli with sogar-core

- Authorization improvements (PR#174, PR#175)

- Add an endpoint to retrieve logs (GET /diagnostics/logs)

- Add an endpoint to retrieve configuration (GET /diagnostics/configuration)

- Add an endpoint to list sessions (GET /sessions)

## 2021.1.5 (2021-06-22)

- `jetsocat` tool has been rewritten and CLI overhauled

- SOGAR registry support

  - Recorded sessions can be pushed to a registry
  - Devolutions Gateway itself can be used as a registry

## 2021.1.4 (2021-05-04)

- Add logs to track all HTTP requests received and processed

- Add Linux service registration support in debian package

- Add Install/Uninstall package commands in PowerShell module

## 2021.1.3 (2021-04-13)

- Fix infinite loop issue when the precondition pdu was not completely received

- Fix possible stability issue with protocol peeking

## 2021.1.2 (2021-03-26)

- Fix broken Linux container image (missing executable)

- Add PowerShell module .zip/.nupkg to release artifacts

- Add experimental session recording plugin architecture

## 2021.1.1 (2021-02-19)

- Fix missing internal version number update

## 2021.1.0 (2021-02-19)

- Internal upgrade from futures 0.1 to 0.3

- TCP listener now routes both RDP and JET

- Remove unneeded dummy HTTP listener

## 2020.3.1 (2020-12-03)

- Fix IIS ARR websocket issue (SEC_WEBSOCKET_PROTOCOL header)

- Update Devolutions Gateway to internal version 0.14.0

## 2020.3.0 (2020-10-27)

- Initial PowerShell module public release

- Update Devolutions Gateway to internal version 0.14.0

- Support file to configure the Devolutions-Gateway (gateway.json)

- Update CLI parameters to match parameters defined in file

- WAYK-2211: candidate gathering jet token restriction

## 0.12.0 (2020-08-25)

- Add Jet V3 connection test support

- Add /jet/health route alias for /health (for simplified reverse proxy rules)

## 0.11.0 (2020-05-28)

- Fix websocket connection. Enable HTTP upgrade for the hyper connection.

- Add jet instance name in health response.

## 0.10.9 (2020-05-13)

- Fix websocket listener. An error was returned by the tls acceptor. Ignore those errors.

## 0.10.8 (2020-05-12)

- Don't panic if listeners future returns an error. Just print the error and close the application

## 0.10.7 (2020-05-12)

- Exactly same as 0.10.6 (forced re-deployment)

## 0.10.6 (2020-05-12)

- Exactly same as 0.10.5 (forced re-deployment)

## 0.10.5 (2020-05-11)

- Exactly same as 0.10.4 (forced re-deployment)

## 0.10.4 (2020-05-11)

- Add module name in logs.

- Add curl to Docker container.

## 0.10.3 (2020-05-08)

- Exactly same as 0.10.2 (forced re-deployment)

## 0.10.2 (2020-05-05)

- Remove color from logs

## 0.10.1 (2020-03-26)

- Exactly same as 0.10.0 (workaround to deploy a new version in prod without issue with ACI)

## 0.10.0 (2020-03-23)

- Add provisioner public key

- DVC with GFX integration

- Fixes an issue where some associations were not removed (ghost associations).
