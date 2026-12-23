# rvncserver

A small VNC server for Wayland desktops. It captures the desktop through the
XDG Desktop Portal and PipeWire and serves the frames over the RFB protocol.

The application is a console process. It does not create a compositor, a
separate desktop session, or a graphical interface.

## Requirements

- Linux with an existing Wayland session
- `xdg-desktop-portal` and a compositor-specific portal backend
- PipeWire
- The PipeWire development files needed to build `lamco-pipewire`
  (for example `libpipewire-0.3-dev` on Debian/Ubuntu)
- The FFmpeg development files used for the High Performance media streams
  (`libavcodec-dev`, `libavutil-dev`, `libswscale-dev` on Debian/Ubuntu; the
  video encoders need a libavcodec built with libx264 and libx265)

## Build

```sh
cargo build --release
```

To build the release binary and Debian package together, use cargo-deb:

```sh
cargo deb
```

The `.deb` is written to `target/debian/`. It declares `xdg-desktop-portal` and
uses cargo-deb's `$auto` dependency detection for linked system libraries.

## Run

Configure an authentication mode and credential file as described below before
the first server start. VeNCrypt is the default and requires its TLS settings;
VNC mode offers TLS-protected authentication when both `tls_cert` and
`tls_key` are configured. The TLS certificate authenticates the server to the
client; client certificates are not required.

```sh
./target/release/rvncserver
```

On startup the desktop portal asks which screen source to share. The server
then waits for the first captured frame and listens for authenticated VNC
clients.

Defaults:

- Listen address: `127.0.0.1`
- Port: `5900`
- Simultaneous clients: `4` (configurable from 1 to 10)

```sh
./target/release/rvncserver --listen 127.0.0.1 --port 5900
```

Raise or lower the simultaneous client limit with `--max-clients <N>` or
`"max_clients": N` in JSON. Connections above the limit are rejected with an
RFB failure reason. Only clients that completed authentication and
initialization count toward the limit; connections still handshaking are
bounded separately (at most 16 in total, at most 4 per address) so
unauthenticated peers cannot occupy client slots.
With multiple clients, clipboard text is broadcast to every client, and input
events from all clients share the same remote desktop.

For long-running sessions, finished client threads are joined and reaped, and
client/frame-store counters are released even if a worker panics. TCP keepalive
closes peers that disappear without closing the connection. Clients idle for
longer than `--client-timeout` seconds (default 300, `"client_timeout"` in
JSON, 0 disables) are disconnected; idle means no client messages and no
pending update request, so quiet viewers of a static screen are kept. A
connection that does not complete authentication and initialization within
`--handshake-timeout` seconds (default 30, `"handshake_timeout"` in JSON) is
closed. A single client message must also arrive completely within 60
seconds, so a peer cannot hold its connection by sending one message byte by
byte.

The portal restore token is stored in an owner-only file at
`$XDG_STATE_HOME/rvncserver/portal-restore-token` (falling back to
`~/.local/state/rvncserver/portal-restore-token`) and reused on later starts, so
restarts usually do not require a new local permission dialog. If the portal
rejects the stored token, session creation is retried without it, and the stale
file is removed when the retry succeeds without issuing a replacement. The
token is never logged.

If the portal or PipeWire stream ends, the server stops serving the frozen
framebuffer and tries to recreate the capture session, reusing the stored token.
It makes at most three attempts with short backoff, each bounded by a timeout.
A restarted stream with different dimensions resizes the desktop live. If
reinitialization fails, the process exits with an error so a service manager
can restart it.

Remote input and clipboard sharing are disabled by default. Enable either
capability explicitly when needed. The matching `--disable-input`,
`--disable-cursor`, and `--disable-clipboard` override a `true` from JSON. VeNCrypt/TLS authentication is the default;
classic VNC authentication can be selected for clients that need it:

```sh
./target/release/rvncserver --enable-input --enable-clipboard
```

Diagnostics are written with a UTC timestamp. The verbosity is `info` by
default and can be changed with `--log-level` (or `log_level` in JSON):
`error` and `warn` keep only problems and security warnings, `info` adds
session and capability lifecycle such as connections and clipboard
transfers, and `debug` adds per-event detail such as input events and
protocol selections.

To restrict framebuffer encodings, set an allowlist in the configuration or on
the command line. `raw` is required as the fallback; when the list is omitted,
the server uses the client's preferred supported encoding. For example, use Raw
only to troubleshoot a client's compressed-image rendering:

```sh
./target/release/rvncserver --encodings raw
```

Supported names are `raw`, `hextile`, `tight`, `zlib`, `zrle`, and `copyrect`.

Zlib, ZRLE, and Tight compress with a configurable deflate level:
`--compression-level <0-9>` or `"compression_level"` in JSON (default 6,
matching the underlying deflate library). Levels 1 to 3 are recommended for
fast local networks: they encode several times faster at a slightly larger
stream size. Level 0 stores the data uncompressed. Raw and Hextile are not
affected by this setting. Tight honors the client's compression-level and
JPEG-quality pseudo-encodings when it advertises them.

When a client asks for server-side framebuffer scaling (`SetServerScaling` in
Apple DH sessions), the server renders the framebuffer at the requested factor
before encoding. The resampling filter is chosen with `--scale-filter <FILTER>`
or `"scale_filter"` in JSON (default `bilinear`). Available filters are
`linear` (an alias of `bilinear`), `bilinear`, `bicubic` (Catmull-Rom),
`mitchell`, `bspline`, and `lanczos3`. Linear/bilinear is the fastest and is
enough for most sessions; `bicubic` and `lanczos3` are sharper, `mitchell` and
`bspline` are softer and free of ringing. Only the damaged rectangles are
resampled, so the cost follows the on-screen change rather than the desktop
size.

For protocol work on Apple's High Performance media session there is an
experimental `--enable-apple-media` flag (or `"enable_apple_media"` in JSON).
It mirrors a macOS server's ServerInit advertisement — flag bit `0x40` and the
wide client-message bitmap — so the viewer attempts its media negotiation. The
virtual display request (`SetDisplayConfiguration`, 0x1d) is answered with a
display layout announcing the requested virtual display — screen 2, off the
console session, at the selected mode's pixel size and density — while the
captured framebuffer stands in for it at the ratio between the two.

**The High Performance media streaming is experimental.** The negotiation
is answered the way a macOS server does and the picture streams over RTP,
but the video is not yet accepted by macOS viewers and the whole media path
is under active study; treat it as a protocol experiment, not a feature.
While the media stream runs, the framebuffer channel is silent the way a
macOS server's is — the picture is the RTP stream, and update requests and
armed pushes are consumed without an answer; control records (layouts,
cursor-free announcements, clipboard) keep flowing and framebuffer updates
resume when the stream stops.

The media negotiation is answered and the picture then streams over RTP. The
viewer's offer (message 0x1c) carries four SRTP master keys — two per stream,
one for each direction, all generated by the viewer, and all four protect the
streams. The answer travels as a media metadata update (the pseudo-encoding
1010 a macOS server answers with): two plists carrying the stream blobs, the
codec this server sends and the canvas its four tiles cover. The video stream is HEVC at
the viewer's payload type 123, in Apple's variant of the RFC 7798
packetization: every payload carries the picture's two-byte decoding order
number, long units fragment into type-49 units, and the picture is split into
horizontal tiles that are separate RTP sources with consecutive SSRCs (the
lowest SSRC is the top tile). The tiles are pictures of **one coded
sequence**: they reference each other across the tiles, so a single encoder
produces them in decode order and each stream only carries its own pictures.
The canvas is the captured framebuffer, which the viewer scales like the RFB
picture. Packets carry Apple's
header extension (the tile picture's packet count and picture counter), the
marker bit closes each tile picture, and the RTP clock runs at 24 kHz. The
packets are SRTP (RFC 3711 AES-256 counter mode with HMAC-SHA1-80) and the
reports travel as SRTCP; this server sends a sender report per tile every two
seconds, retransmits what the viewer's negative acknowledgements ask for, and
answers picture-loss indications with a fresh IRAP.

The media streams use the announced ports, UDP 5900 (audio) and 5901 (video),
and the viewer is expected on the same port numbers at the address it
connected from. Only one media session can run at a time: a second one cannot
bind the ports and keeps the RFB picture instead. Audio is negotiated but not
streamed yet, so a High Performance session shows the video layer and no
sound. Message types this server does not implement are traced instead of
closing the session: clients write one message per encrypted record, so the
rest of the record is the rest of the message, and it is logged as a bounded
hex dump at `debug` level. The trace can contain whatever the client put in
the message. Known input and clipboard messages are never dumped. A message
larger than one record, or an unknown message before the record layer starts,
can still desynchronize or close the session.

For studying what a real Apple server sends there is also an experimental
`--apple-discover <HOST:PORT>` mode. It connects to a macOS screen sharing
server as a client with Apple DH authentication (`--password-file` points at
that server's own credentials), asks for the High Performance virtual
display, and prints every message the server sends — in the clear, because
the session keys are the client's own. The observations made with it are what
the server side is built against.

By default, settings are loaded from `$XDG_CONFIG_HOME/rvncserver/config.json`
or `~/.config/rvncserver/config.json`. Pass `--config <PATH>` to select another
file. Command-line options override values from JSON. Paths in the JSON file are
relative to that file's directory; command-line paths are relative to the
current directory.

The server stays in the foreground by default. Set `"daemonize": true` in JSON
or pass `--daemonize` to fork into a detached session. Use `--foreground` to
override a JSON daemon setting. The original process reports
`daemon started with pid` only after the daemon has fully started: credential
loading, port binding, portal session setup, the first captured frame, and the
RFB listener. If startup fails — for example, because the port is already in
use — it prints the error, exits with a failure status, and leaves no daemon
or PID file behind. Select diagnostics output with
`"log_target": "file"` or `"log_target": "journald"` in JSON, or
`--log-target file|journald`. File logging requires `log_file` or
`--log-file <PATH>` and appends to an owner-only file; JSON paths are relative to
the config file. Journald logging uses the system syslog interface and is
collected by systemd-journald. File logs rotate at 50 MB by default and retain
10 compressed backups. Override these with `log_max_size` and
`log_max_rotations` in JSON, or `--log-max-size <SIZE>` and
`--log-max-rotations <N>`. Sizes accept `B`, `KB`, `MB`, and `GB` suffixes
(case-insensitive, binary units where 1 KB = 1024 bytes); a bare number means
bytes. Rotated files are named `<log>.1.gz`, `<log>.2.gz`, etc. Set rotations to
`0` to keep no backups. Rotation checks the size before each application log
entry, so one large entry can exceed the threshold. The default target is
stderr; daemonized stderr goes to `/dev/null` unless a log target is selected.
The 50 MB/10-backup defaults apply when file logging is selected; they do not
affect stderr or journald. Set `enable_cursor: true` in JSON or pass
`--enable-cursor` to send the cursor shape (`RichCursor`) and movement
(`PointerPos`) separately when a client advertises support. Clients that
advertise neither pseudo-encoding get the cursor composited into the image
instead. Cursor updates are disabled by default and depend on the compositor
providing cursor metadata through PipeWire.
Manage the daemon by its
PID with `rvncserver --stop`, which sends SIGTERM and waits up to 10 seconds for
graceful shutdown. The daemon writes and removes a PID file at
`$XDG_RUNTIME_DIR/rvncserver.pid` (falling back to
`$XDG_STATE_HOME/rvncserver/rvncserver.pid` or
`$HOME/.local/state/rvncserver/rvncserver.pid`). Override it with `pid_file` in
JSON or `--pid-file <PATH>`; pass the same path to `--stop` if needed. PID files
include process start-time data to avoid signaling a reused PID. This is not a
service-manager integration. Use `rvncserver --status` to report whether the
daemon is running, starting, or stopped. When running, status also prints the
active effective configuration (including command-line overrides) from a
private sidecar file next to the PID file. The sidecar contains configuration
values and credential-file paths, but never credential contents. A second
daemon launch using the same PID-file path is rejected while the first instance
is starting or running.

Example configuration:

```json
{
  "listen": "127.0.0.1",
  "port": 5900,
  "max_clients": 4,
  "client_timeout": 300,
  "handshake_timeout": 30,
  "compression_level": 6,
  "capture_probe": null,
  "enable_input": false,
  "enable_cursor": false,
  "enable_clipboard": false,
  "daemonize": false,
  "log_target": "file",
  "log_level": "info",
  "log_file": "rvncserver.log",
  "log_max_size": "50MB",
  "log_max_rotations": 10,
  "pid_file": null,
  "encodings": ["raw", "zrle", "copyrect"],
  "auth_mode": "vencrypt",
  "tls_cert": "server.crt",
  "tls_key": "server.key",
  "password_file": "credentials.txt"
}
```

For VeNCrypt, generate a server certificate/key and owner-only credentials
file (replace the sample password with a long unique value):

```sh
mkdir -p ~/.config/rvncserver
openssl req -x509 -newkey rsa:3072 -nodes -days 365 \
  -keyout ~/.config/rvncserver/server.key \
  -out ~/.config/rvncserver/server.crt \
  -subj '/CN=rvncserver' \
  -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1'
printf 'rvnc\nreplace-this-with-a-long-unique-password\n' \
  > ~/.config/rvncserver/credentials.txt
chmod 600 ~/.config/rvncserver/server.key ~/.config/rvncserver/credentials.txt
```

Add the generated `server.crt` to the VNC client's trusted certificates. For
remote access, issue a certificate with the actual DNS name/IP in its subject
alternative names and keep the private key and credential file private.

When the certificate is loaded, the server writes a one-line summary to the
log: subject, issuer, serial number, validity window, public key type and
size, and the SHA-256 fingerprint of the leaf certificate, plus the size of the
chain when more than one certificate is configured. Only public certificate
fields are logged; the private key is never written out. An expired or not yet
valid certificate is called out in the same line, but does not prevent startup
because rustls has already accepted the identity.

VeNCrypt uses `X509Plain`; clients must support that security subtype and trust
the configured server certificate. Its password file contains username and
password on separate lines. For `auth_mode: "vnc"` (or `--auth vnc`), clients
use classic VNC Authentication; the password is limited to 8 bytes and may be
provided as a one-line file, or as the second line of the same two-line file.
Both credential-file formats require owner-only permissions (`chmod 600`).
`auth_mode: "vnc"` uses TLS when both `tls_cert` and `tls_key` are configured.
In that case it offers VeNCrypt with the sub-types `X509Vnc` (preferred) and
`VncAuth`, plus the plain VNC Authentication security type. RFB 3.8 clients may
select TLS or any of the plaintext VNC authentication paths; RFB 3.3 clients
use plaintext VNC because VeNCrypt is not available in that version. This
explicitly permits a plaintext downgrade, and the server logs a warning when it
is used. Without both TLS settings, VNC mode is plaintext only. Clients must
support X509Vnc and trust the server certificate to use TLS; client
certificates are not required. The desktop portal requests
permission for enabled input and clipboard capabilities.
If the portal does not provide clipboard support, the server warns and continues
without clipboard sharing. Authenticated clients can use any enabled capability.

To select VNC password authentication from the command line, provide a
password-only file (maximum 8 bytes) and use `--auth vnc`; it can also be
selected with `"auth_mode": "vnc"` in JSON. Configure the TLS certificate and
key to enable X509Vnc in VNC mode. RFB 3.8 clients can then choose X509Vnc or
plaintext VNC (as security type 2 or as the VeNCrypt `VncAuth` sub-type, for
clients whose enabled security types reach VeNCrypt first); RFB 3.3 clients use
plaintext VNC. When using the two-line credential file, VNC mode uses the second
line as the password.

Apple's legacy DH authentication is experimental and can be selected with
`--auth apple-dh` or
`"auth_mode": "apple-dh"` for testing. It requires an owner-only credential
file with username and password on separate lines (each 1 to 64 bytes and
without NUL bytes, which the fixed-width wire fields cannot carry), and
advertises Apple's non-standard `RFB 003.889` version and SecurityType 30.
The server implements Apple's extended ServerInit, push framebuffer updates,
session mode messages, and DH-key-encrypted keyboard/pointer input. Apple
button-mask bits 2 and 3 are translated to the RFB middle/right convention.
The server accepts Apple's `SetEncryption` negotiation and AES-128-CBC record
layer, including integrity/sequence checks, one-message-per-record framing at
macOS's own record size, and the initial framebuffer rekey.
The rekey answers `SetEncryption` command 1 at once, as macOS's viewers expect,
and after the client's input toggle (command 2) the server sends the
`AppleDisplayLayout` metadata update macOS sends at login. `SetServerScaling`
and `SetDisplay` are accepted and answered with the confirming layout, and
every `SetEncodings` listing DisplayInfo or the layout encoding earns another
layout report, as macOS does. This legacy Apple format is not TLS or modern
authenticated encryption; it is used when the client requests it, and
unencrypted sessions remain possible.
Apple's gesture/scroll extension (message 0x17) is not implemented. When
clipboard sharing is enabled, Apple DH sessions use Apple's `AutoPasteboard`
and compressed pasteboard-archive messages rather
than standard `ClientCutText`/`ServerCutText`. Archive input and output are
bounded to 8 MiB per archive and 1 MiB of UTF-8 text, and covered by
protocol tests. Clipboard transfer was verified live with macOS Screen
Sharing in both directions, including Cyrillic text. Host-to-client clipboard
changes use Apple's two-step promise/fetch exchange; other formats are ignored,
and only UTF-8 text is transferred.

Use `--help` for the complete command-line interface.

### Capture probe

To verify portal and PipeWire capture without starting the RFB listener:

```sh
./target/release/rvncserver --capture-probe /tmp/desktop.ppm
```

This captures one normalized frame and writes it as a binary PPM file.

## Supported RFB behavior

- RFB 3.8 version negotiation for authenticated server sessions
- VeNCrypt X509Plain (TLS plus username/password authentication; default)
- Classic VNC Authentication (RFB SecurityType 2), selectable with `--auth vnc`
- VNC Authentication with optional TLS via VeNCrypt X509Vnc when both TLS files
  are configured; VNC mode also offers plaintext fallback, including the
  VeNCrypt `VncAuth` sub-type
- Experimental Apple DH authentication (SecurityType 30 and RFB 3.889), opt-in
  with `--auth apple-dh`; extended ServerInit, push updates, encrypted
  key/pointer input are implemented and verified live with macOS Screen
  Sharing. With clipboard enabled, Apple pasteboard archive text transfer has
  also been verified live in both directions, including Cyrillic text.
- Up to `max_clients` simultaneous clients (default 4, maximum 10); excess
  connections are rejected with an RFB failure reason
- 8-, 16-, and 32-bit true-color client pixel formats, including RGB332,
  RGB565, and 24-bit color in 32-bit pixels with either byte order
- Tight, Zlib, ZRLE, Hextile, and Raw when offered by the client, selected
  according to its encoding preference order. CopyRect is used
  opportunistically when the server can verify a matching source in the
  client's known framebuffer. ZRLE picks the smallest tile subencoding
  (solid, packed palette, palette RLE, plain RLE, or raw) per 64x64 tile.
  Tight sends each rectangle with the cheapest method that fits its content:
  a solid fill, a palette filter (2 or up to 256 colors), JPEG for
  photographic content when the client advertised a quality level, or
  compressed pixels through one of its four zlib streams (see
  [Tight encoding](#tight-encoding) for the details)
- DesktopSize pseudo-encoding: resolution changes are announced live and the
  desktop resizes without disconnecting clients that support it
- All monitor streams selected in the portal are composed into one desktop at
  their logical positions and served as a single framebuffer
- Keyboard keysym events and pointer motion/buttons/scroll through the
  permission-controlled RemoteDesktop portal when `--enable-input` is set.
  RFB button bits follow the protocol specification: buttons 1-3 are the
  left/middle/right mouse buttons, buttons 4-7 are wheel steps
  (up/down/left/right), and button 8 is the Back button
- Bidirectional text clipboard transfer through the portal when
  `--enable-clipboard` is set. Standard RFB clients use CutText; Apple DH
  sessions use Apple's pasteboard archive messages.
- Full responses for non-incremental requests and damage-region rectangles for
  incremental requests. Damage regions come from PipeWire metadata when the
  producer supplies it and are computed by comparing frames otherwise, so a
  producer that omits damage metadata does not force full-frame updates
- Bounded damage history; missed or unavailable damage falls back to a full
  framebuffer region to preserve correctness
- Per-peer rate limiting of authentication attempts
- Clean handling of client disconnects and partial socket reads/writes

### Tight encoding

Tight (RFB encoding type 7) is negotiated like the other encodings: it is
used when the client offers it and it is not excluded by the `--encodings`
allowlist. Each rectangle is sent with the cheapest method that fits its
content, chosen in this order:

- **Fill** — every pixel is the same color: one pixel value follows the
  control byte and nothing is compressed.
- **Palette** — 2 to 256 distinct colors: the palette and one index per
  pixel are compressed on a dedicated zlib stream. Two-color rectangles
  pack their indices one bit per pixel, most significant bit first, with
  each row padded to a byte boundary; larger palettes use one byte per
  pixel.
- **JPEG** — lossy photographic content. It is used only when the client
  advertised a quality level, the pixel format is 16 or 32 bits per pixel,
  the rectangle has more colors than any palette, and its raw data is at
  least 2 KiB (below that a JPEG frame header outweighs the saving). If
  the encoded frame would exceed the encoding's compact length limit
  (about 4 MiB), the rectangle falls back to compressed pixels.
- **Compressed pixels** — everything else: filtered pixel data compressed
  on a zlib stream.

Filtering stays deliberately small: the palette filter and a plain copy of
the pixels are used, and the gradient filter is never emitted, so clients
never need to implement it. Filtered data shorter than 12 bytes is sent
uncompressed and without a length prefix, as both sides derive that size
from the rectangle geometry. Pixel values use the compact three-byte RGB
`TPIXEL` form exactly when the negotiated format has 32 bits per pixel,
depth 24, eight bits per color component, and byte-aligned shifts;
otherwise each value is the full client pixel.

Four persistent zlib streams carry the compressed data — one for
two-color palette data, one for palettes of up to 256 colors, one for
unfiltered pixels, and one reserved — so differently shaped rectangles do
not disturb each other's compression history. Every chunk decodes to
exactly its own rectangle's data and ends at one zlib sync-flush boundary
(see the TigerVNC viewer notes under limitations).

The client's pseudo-encodings are honored as hints:

- JPEG quality level (-23 highest to -32 lowest) enables JPEG and picks the
  lossiness: quality 0-9 maps to JPEG quality 30-93.
- Compression level (-247 highest to -256 lowest) picks the deflate level
  for the zlib streams (0-9). A level change rebuilds the streams and tells
  the client to reset them in the next control byte.

Rectangles are at most 2048 pixels wide, as the encoding requires; wider
damage rectangles are split into strips before they are sent. Tight
rectangles work with CopyRect like every other encoding's: when the
client's known framebuffer already contains the same pixels elsewhere, the
rectangle is sent as CopyRect instead. The `--compression-level` setting
applies to the zlib streams when the client does not send its own hint;
fill and JPEG rectangles do not use it.

## Current limitations

- TLS certificate trust must be configured on each client using VeNCrypt.
  Protect the private key and credential file; the server rejects either file
  if it has group/other permission bits set.
- TLS-protected VNC requires RFB 3.8 and a client that supports X509Vnc. VNC
  mode permits plaintext fallback: RFB 3.3 clients use it, and RFB 3.8 clients
  may select it (as security type 2 or as the VeNCrypt `VncAuth` sub-type). Use
  `vencrypt` when TLS must be mandatory. No client certificate is required.
- Each compressed rectangle chunk ends at exactly one zlib sync-flush
  boundary and contains all of its rectangle's data. Clients decode one
  rectangle per chunk and re-bind their zlib stream at rectangle
  boundaries; TigerVNC's Java viewer additionally drops decoded data when
  a chunk carries redundant trailing sync blocks (its `ZlibInStream`
  delivered 376832 of 404950 bytes for one captured rectangle), so the
  chunking is kept to the conventional single flush per rectangle.
- TigerVNC's Java viewer (1.16.x, `ZlibInStream` over jzlib) can still drop
  the connection with "EndOfStream" on a chunk whose decoded data exceeds
  16384 bytes and does not compress: its reader needs another input read
  while the inflater still holds decoded data, and treats the exhausted
  chunk as end of stream. This is a viewer bug that affects ZRLE, Zlib, and
  the Tight zlib streams alike (two ZRLE chunks of a captured live session
  reproduce it), and it is data-dependent: content that compresses decodes
  fine at any size. The C++ TigerVNC viewer and macOS Screen Sharing are
  unaffected. Tight JPEG rectangles never use zlib and are immune; so are
  fills and small palette rectangles. Upstream report pending.
- The VeNCrypt sub-types `TLSNone`, `TLSVnc`, and `TLSPlain` use anonymous TLS
  cipher suites (`TLS_ECDH_anon`/`TLS_DH_anon`), which the server's TLS library
  does not implement, so they are never offered. A client whose enabled
  security types include only those sub-types reports "No valid VeNCrypt
  sub-type" and must enable X.509 or unencrypted VNC authentication to
  connect.
- Plain VNC mode is unencrypted, uses obsolete DES, truncates password security
  to at most 8 bytes, and permits offline guessing from captured challenges. Do
  not use it on untrusted networks.
- Apple DH mode is experimental. `SetEncryption`, its rekey timing, the
  display layout, `SetServerScaling`, and the record framing are implemented
  and advertised. Apple uses legacy AES-128-CBC and SHA-1 here; this is not a
  substitute for TLS. Rekeying an already encrypted session is unsupported and
  closes the connection. `SetServerScaling` is honoured: the framebuffer is
  rendered at the requested factor with the `--scale-filter` resampling filter
  (default bilinear) and the layout reports it, with pointer coordinates kept
  in the unscaled framebuffer. The
  gesture/scroll extension (message 0x17) remains unsupported. Without
  client-requested `SetEncryption`, session traffic remains unencrypted after
  login. The High Performance media session streams its video layer (HEVC
  over SRTP, negotiated in message 0x1c) but no audio: the answer announces an
  audio stream that stays silent. Long-term reference pictures, the audio
  codec, and media sessions for more than one client at a time are not
  implemented.
  Verified live with macOS Screen Sharing in December 2026 in Standard mode:
  login, the encrypted record layer, display layout, server-side scaling,
  framebuffer updates, cursor and pointer input all work in a stable session.
  The viewer asks for a scale matching its window size, which the server
  applies.
  Verified live with macOS Screen Sharing in December 2026: authentication,
  push updates, mouse/keyboard input, and bidirectional pasteboard archive
  text work in a stable session. Cyrillic clipboard text was also verified.
- VeNCrypt requires RFB 3.8; plaintext VNC Authentication also supports RFB 3.3.
- macOS Screen Sharing works as a client with VNC Authentication. It does not
  implement VeNCrypt, so use `--auth vnc` with it. Clipboard text was not
  observed in either direction in tested VNC-auth sessions; Apple DH mode
  uses a separate native pasteboard protocol.
- VeNCrypt X509Plain client compatibility varies; use a client that supports
  this subtype. Authentication attempts are
  rate-limited: five failures within a minute lock the peer out for five
  minutes.
- All monitor streams selected in the portal are composed into one
  framebuffer at their logical desktop positions and served as a single
  desktop. Gaps between monitors stay black. Pointer input is routed to
  the monitor under the cursor.
- Multiple clients share one input stream and one clipboard: the most recent
  keyboard or pointer event from any client wins, and clipboard updates are
  broadcast. There is no per-client input ownership or arbitration.
- Remote clipboard text is bounded to 1 MiB per message and delivered at
  most 16 messages (4 MiB) per client per 10 seconds; further cut text in the
  window is discarded instead of being published and echoed to every other
  client. Delivered messages pass through a four-deep queue, so a client that
  sends faster than the local clipboard is updated waits for queue space
  instead of growing server memory without bound.
- The RFB ClientInit shared flag is ignored; new clients never disconnect
  existing clients.
- Connections above `max_clients` are rejected with an RFB failure reason
  during security negotiation. Only clients that completed authentication
  and initialization count toward `max_clients`; connections still
  handshaking are bounded separately (at most 16 in total, at most 4 per
  address). Rejections are explained off the accept loop, so a flood of
  rejected connections cannot stall new ones; once four rejections run at
  once, later ones are closed without the failure notice.
- Clients idle for longer than `--client-timeout` (default 300 seconds, 0
  disables) are disconnected. Idle means no client messages and no pending
  update request, so quiet viewers of a static screen are kept. Dead peers
  are also detected through TCP keepalive (60 seconds idle, then three
  probes at 10-second intervals).
- The authentication and initialization phase times out after
  `--handshake-timeout` seconds (default 30).
- One client message must arrive completely within 60 seconds; a client that
  stalls or trickles bytes mid-message is disconnected.
- Full (non-incremental) refreshes are rate-limited to one per 2 seconds per
  client; a refresh requested inside the window is queued and served when it
  expires. The first refresh of a session and the refresh after a desktop
  resize are never delayed.
- With `--enable-cursor`, clients without cursor pseudo-encodings get
  the cursor composited into the image instead. CopyRect is disabled for
  such clients because the server cannot verify their composited pixels.
- Input and clipboard forwarding are disabled by default and require explicit
  CLI opt-in and portal permission. Clipboard support is text-only; RFB's
  Latin-1 CutText is converted to/from UTF-8 for the desktop clipboard.
  Apple DH pasteboard archives carry UTF-8 directly, preserving non-Latin
  scripts such as Cyrillic.
- Tight rectangles are at most 2048 pixels wide and wider damage rectangles
  are split into strips. The palette and copy filters are used; the gradient
  filter is never emitted, so clients never need to apply it. JPEG is used
  only when the client advertised a quality level (pseudo-encodings -23 to
  -32) and only for 16- and 32-bit pixel formats. ZRLE picks the smallest
  tile subencoding per 64×64 tile: solid, packed palette, palette RLE, plain
  RLE, or raw. CopyRect source discovery is deliberately bounded to
  nearby regions and only runs after the client has received a full framebuffer.
  Hextile sends complex or noisy 16×16 tiles as Raw within the Hextile rectangle.
- Capture negotiates shared-memory buffers first and falls back to DMA-BUF
  when they deliver no frames at all: every frame has to be copied into CPU
  memory before it can be sent to a client, and reading a GPU-resident DMA-BUF
  frame can cost hundreds of milliseconds on discrete-GPU systems while a
  shared-memory frame copies in about a millisecond. Direct FD passthrough is
  disabled either way. Lamco maps and copies supported linear DMA-BUFs into
  CPU memory; non-linear or non-mappable buffers may be skipped or unreadable.
- Damage metadata is optional for producers and some omit it (observed with
  COSMIC on shared-memory buffers: neither `SPA_META_VideoDamage` nor
  `SPA_META_Header` is attached). The server then computes damage by comparing
  each captured frame with the previously published one, which costs one
  frame-sized comparison per frame and reports changed areas as merged row
  bands, so an update can be larger than the exact damage.
- While no client is connected, capture is throttled to one frame per second
  so the server does not copy and process frames for nobody. The framebuffer
  stays recent enough that a client connecting later starts from an image no
  more than about a second old; a connected client receives every frame. The
  throttle is released within a second of a client connecting.
- Non-identity buffer transforms are rejected rather than displayed
  incorrectly.
- Resolution changes are announced live through the DesktopSize
  pseudo-encoding; clients that do not support it are disconnected on a
  resolution change, as before.
- The server requests application-scoped portal permission persistence and
  stores the restore token in an owner-only state file. If the backend
  explicitly rejects persistence, it reports the fallback and retries capture
  with non-persistent permissions. A rejected stored token is discarded and
  session creation is retried once without it. Other portal errors are not
  retried.
- Capture loss is handled by recreating the portal and PipeWire session. A
  restarted stream with different dimensions resizes the desktop live; the
  server keeps running.
- Capture-loss detection uses PipeWire stream state events (`Error` and
  `Unconnected`). A stream that stops producing frames without reporting a
  state change is not treated as lost, and a paused stream is left alone. A
  silent failure that emits no state event may therefore not be detected.
- Restore-token persistence depends on the portal backend honoring
  application-scoped tokens. A backend that does not return a token will still
  prompt for permission after a restart.
- The portal source type is left to the backend default. This is required for
  COSMIC's combined RemoteDesktop session; other portal backends may interpret
  an empty source-type mask differently.

## Tested environments

- Server: COSMIC desktop (latest release as of November 2026) on Pop!_OS 24.04
  LTS (noble), with `xdg-desktop-portal-cosmic` (PipeWire 1.6.8 at the first
  verification). COSMIC rejects application-scoped persistence; the
  non-persistent fallback works.
- Shared-memory capture and the idle throttle were verified on the same COSMIC
  setup, on a machine with a discrete AMD GPU and an Intel display. There the
  DMA-BUF path read back at about 23 MB/s, which cost roughly 360 ms of CPU per
  1920x1080 frame and pinned one core even with no client connected; with
  shared-memory buffers capture idles at about 2% of one core with no client
  and about 27% of one core while clients receive full-rate frames. The
  DMA-BUF fallback has not been exercised against a producer that refuses
  shared-memory buffers.
- The per-client encoding path was measured with one client on a 6-core
  machine (release build). A 1920x1080 desktop-content update cost about
  24 ms to build as ZRLE tiles and under 1 ms to compress; noisy
  full-motion content is compression-bound instead (about 165 ms per full
  frame at the default compression level). Tile building is split across
  worker threads sized from the physical core count, counting
  hyperthreading siblings once, which brought a full desktop update from
  about 31 ms to about 10 ms. The per-chunk decompression that proves each
  compressed chunk self-contained costs about 2% of compression time.
- macOS Screen Sharing is the primary test client. Framebuffer updates,
  keyboard and pointer input (including modifiers and special keys), and
  connection handling were exercised through it — including sustained
  day-to-day development done over the VNC session itself. It connects with
  VNC Authentication over the RFB 3.3 plaintext path. Clipboard was not
  observed crossing the VNC-auth session. Apple DH pasteboard archive
  interoperability, including bidirectional Cyrillic text, was verified
  separately.
- TigerVNC Java viewer v1.16.2 (20260326) was verified in December 2026
  against `auth_mode: "vnc"` with TLS configured: RFB 3.8, VeNCrypt with the
  `X509Vnc` sub-type, and — with X.509 and anonymous TLS disabled in the
  viewer's options — VeNCrypt with the plain `VncAuth` sub-type. Keyboard and
  pointer input and bidirectional text clipboard work in both configurations.
  Tight rectangles (fill, palette, JPEG, and compressed-pixel methods) were
  replayed through the viewer's own `TightDecoder` classes and decode to
  pixels identical to the source frame for every lossless method. Tight was
  also exercised live in a desktop session in December 2026 (v1.10.0) with
  this viewer, as was ZRLE (the encoding this server offered before Tight);
  both passed their live checks.
- Steam with several games was played through the session, exercising
  full-motion content and keyboard input under load. Capture and a full
  1920x1080 Raw framebuffer update were also verified with a local RFB
  protocol client.
- GNOME, KDE Plasma, Sway, and Hyprland have not been tested yet.
- Multi-monitor composition and live desktop resizing are implemented and
  unit-tested but not yet verified against a live multi-monitor session.

## Project layout

- `src/lib.rs`: library root shared with the tests: logging macros and CPU
  topology helpers used to size worker threads
- `src/main.rs`: command-line entry point, daemon and PID-file lifecycle
- `src/server.rs`: application wiring: capture lifecycle and the RFB listener
- `src/cli.rs`: command-line parsing and validation, JSON configuration
- `src/capture.rs`: XDG Desktop Portal and multi-stream PipeWire capture
- `src/composite.rs`: multi-monitor layout and frame composition
- `src/framebuffer.rs`: frame normalization and the shared latest-frame store
- `src/cursor.rs`: cursor normalization and state
- `src/input.rs`: RFB input events and Latin-1 clipboard conversion
- `src/logging.rs`: timestamped logging, journald, and rotating file logs
- `src/clipboard/`: clipboard backends (XDG Desktop Portal and Wayland)
- `src/media.rs`: H.264/HEVC encoding of the captured frames (system FFmpeg)
- `src/media_rtp.rs`: Apple media streams: SRTP/SRTCP, HEVC RTP packetization,
  tile streaming and the viewer's feedback
- `src/rfb/`: RFB protocol implementation
  - `mod.rs`: protocol flow, client sessions, and wire I/O
  - `listener.rs`: TCP listener and per-client worker threads
  - `auth.rs` and `security.rs`: credentials, TLS identities, security negotiation
  - `pixel.rs`: client pixel formats
  - `encoding.rs`: framebuffer update scheduling and encodings
  - `damage.rs`: damage-region accumulation and rectangle math
  - `hextile.rs`: Hextile tile encoding
  - `tight.rs`: Tight encoding (fills, palette filters, JPEG, zlib streams)
  - `zrle.rs`: ZRLE tile encoding
  - `apple_record.rs`: Apple's encrypted record layer
  - `apple_discover.rs`: the `--apple-discover` client
  - `media_negotiation.rs`: Apple media negotiation (message 0x1c)
- `src/error.rs`: application error type
