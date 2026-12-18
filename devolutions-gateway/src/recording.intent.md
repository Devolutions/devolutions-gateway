# Recording
A recording is a continuous stream of bytes pushed by a client that holds a valid recording token.
A recording contains one or more clips.
The URL is `/jet/jrec/push/{sessionId}?fileType={fileType}`.
The `fileType` is required and is one of `webm`, `asciicast`, `trp` and `slog`.
When a session whose token requires recording starts and no recording starts for it within a short time, Gateway closes the session as a recording policy violation.


# Artifacts
Artifacts are files that are not recordings; the only kind today is `ai-analysis`, stored with the `slog` file type.
An endpoint to push artifacts is wanted later.
Gateway replaces the manifest in one step and never rewrites it in place, so neither a reader nor a crash ever leaves half of it.


# Ending a recording
We use WebSocket close code 4011 to indicate that the producer actively terminates the recording.
As soon as 4011 is received:
- the recording is no longer active;
- the shadow viewers are notified;
- the associated session is closed subject to the recording policy.

Every other close, including a WebSocket close without a code or with code 1000, and a connection lost without any close, is treated as a network interruption or a clip switch.
In that case, the recording stays active until its reconnection timeout passes.
Gateway does not refuse a later push for the same session with a new token after 4011.


<a id="compaction"></a>
# Compaction
When the XMF native library is loaded, Gateway remuxes each WebM clip once its push ends, whether or not compaction then runs or succeeds; without the library, the clip stays exactly as recorded.
Compaction replaces the clip only when its remuxed output is strictly smaller; otherwise the remuxed clip stays.


<a id="push-events"></a>
# Push events
A push carries bytes in both directions: the producer sends the recording, and Gateway sends push events.
A push event is one thing Gateway tells the producer about its recording.
We use WebSocket subprotocols to negotiate this, as the shadow endpoint does: a producer that offers `jrec-push.v2` gets push events, and a producer that does not offer it is sent nothing, because the first producers never read what Gateway sends.
The recording bytes a producer sends are the same with and without the subprotocol.
Each push event is one WebSocket message holding one JSON object, and its `kind` names the event.
A producer ignores a `kind` it does not know, so a new kind of push event needs no new subprotocol.
The `viewers` push event gives the number of announced shadow viewers that stream the recording live; Gateway sends it when the push connects and whenever that number changes.
A shadow viewer is announced only when its `/shadow` request carries `announce=true`; a viewer that does not ask is never counted, because telling the recorded user is opt-in and the watching side decides it.
Shadow viewers that keep streaming while the producer reconnects stay in that number.
Gateway sends push events to every producer that negotiated them; whether a viewer is announced is that viewer's choice, and whether the recorded user is shown it is the producer's choice, so Gateway has no setting for it.
When Gateway cannot send a push event, the recording continues.
