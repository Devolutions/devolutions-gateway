# Shadow-player demo is invisible

## Reproduction

1. Run the shadow-player demo at `http://127.0.0.1:5174`.
2. Point it to Gateway `http://127.0.0.1:7272` and token server `http://127.0.0.1:8081`.
3. Replay the captured DVLS recording and click **Play** for its active recording.

## Failure

Chrome receives and decodes the WebM segments, but the player remains invisible.
The `shadow-player` host and its active video both have a `0×0` layout rectangle.

## Cause

The demo stylesheet assigns width and height to the removed `webm-stream-player` element instead of `shadow-player`.

## Verification

After changing the selector, Chrome gives the host and active video an `803×609` layout rectangle.
The active video decodes at `1720×945`, plays through its `0–6.657s` buffer, and finishes without console, protocol, WebSocket, or media errors.

## Clip playback regression

The demo originally switched to a new clip as soon as its video fired `loadeddata`.
Chrome observed the old clip at `4.44/5.62s` when the new clip replaced it, so the player skipped about `1.18s`.
Pausing the active video also left `shouldPlay` set, so the next clip forced playback to resume.

The player now queues ready clips and activates only the next sequence after the active video fires `ended`.
Chrome observed transitions at `12.246/12.246s`, `12.666/12.666s`, `6.657/6.657s`, and `18.413/18.413s`, with each prior video reporting `ended=true`.
While paused at `3.511s`, three later clips remained queued at `currentTime=0`.
After playback resumed, the player finished the paused clip at `18.413/18.413s` and activated the next sequence rather than the newest sequence.
