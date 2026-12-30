# V360 Pro / CloudBirds PPCS findings

This document records the reverse-engineering findings that led to the
`v360-rtsp-native` implementation. It contains no device password, DID, or other
credential from a tested camera.

## Target

- Android package: `com.dayunlinks.cloudbirds` (V360 Pro)
- APK inspected: version `7.3.0`, versionCode `718`, minSdk 24, targetSdk 36
- Split APKs included `base.apk`, `split_config.arm64_v8a.apk`,
  `split_config.en.apk`, `split_config.xxhdpi.apk`
- Native PPCS library in the arm64 split:
  `lib/arm64-v8a/libPPCS_API.so`
  - SHA-256:
    `1bcdf00f6f7dac8e493907374be3abffdf2dbd7274d0d8dffcbaad009ef6a8e6`
  - `PPCS_GetAPIInformation`: version `5.2.2.0`, built Jul 3 2025
  - Exported both C and JNI entry points for `PPCS_Initialize`,
    `PPCS_ConnectByServer`, `PPCS_Write`, `PPCS_Read`, `PPCS_Check`, etc.

## Android app data

On a rooted device, the app's Room database is at:

```text
/data/user/0/com.dayunlinks.cloudbirds/databases/com.dayunlinks.cloudbirds.db
```

The `device_info` table contains one row per bound camera. Relevant columns
observed in the schema and a test row (values omitted):

- `did` - device ID
- `pwd` - camera device password, stored in plaintext
- `dev_name` - display name
- `dev_type` - device type string; a normal camera was type `01`
- `is_shared_device`, `shared_device_id`, `shared_auth`, `userNo` in `extra`

The app preference file `shared_prefs/qn.xml` stores values keyed by suffixes
containing the DID, for example `device_ip_<DID>`, `device_flash_version_<DID>`,
and `device_manufacture_<DID>`. The string values are AES-128-ECB encrypted and
base64 encoded. They decrypt using the static app key found in
`SharedPreferencesUtil` (`24QLQzq5DZjy4oiu`). Decrypted fields included the
camera's cached LAN IP, service IP, firmware string, and device capabilities.

Other app constants found during APK inspection:

- `AesUtil.DATA_KEY = "iyy17m8d2ah9care"` (also used by the QR share-code
  decoder)
- `AesUtil.WEB_KEY = "iyy18m8d25h9care"`
- `AesUtil.DOMAIN_KEY = "GO9gbwFjTcP9QOXR"`
- `AesUtil.URL_KEY = "24QLQzq5DZjy4boX"`
- `SharedPreferencesUtil.password = "24QLQzq5DZjy4oiu"`

The camera password is not the V360 Pro account password. The QR share-code path
is base64 of AES-128-ECB ciphertext with PKCS7 padding, using
`iyy17m8d2ah9care`; the JSON payload contains `did`, `pwd`, `name`, etc.

## PPCS LAN-direct protocol

The native server uses only the LAN UDP protocol on camera port `32108`; it does
not need the Android library, DID, cloud init strings, or PPCS server keys.

### Handshake

1. Client sends LAN search `F1 30 00 00` to UDP `32108` (direct camera address,
   subnet broadcast, and limited broadcast are attempted).
2. Camera replies from a random UDP source port with `F1 41` PunchPkt.
   Observed PunchPkt payload is 20 bytes and carries the device identity.
3. Client echoes the exact PunchPkt back to the camera's source port.
4. Camera sends `F1 43` (extended DevLgn, 44-byte payload).
5. Client replies with `F1 44` SDevLgnAck, 20 bytes total: 4-byte header
   (`F1 44 00 10`), 8 zero bytes, local port twice as big-endian u16, local IPv4
   as big-endian u32.
6. Camera sends `F1 42` P2P_RDY.

### DRW transport

- Data packet outer header: `F1 D0` + total payload length big-endian u16.
- Inner header: `D1 channel seq_be16` followed by payload; payload is split into
  1024-byte chunks, each with its own sequence number per channel.
- Receiver sends `F1 D1` ACK frames:
  `F1 D1 [len u16] [D1 channel count u16] [seq_be16 ...]`.
- Sequence numbers are reordered per channel; missing packets are waited for
  rather than skipped.
- Keepalive: `F1 E0` and reply `F1 E1`; the camera also sends `F1 42`/`F1 E0`
  keepalives. The receiver sends `F1 E1` replies.
- On session close, `F1 F0` is sent.

### Channels and IOCTRL

- Channel 0: IOCTRL command and response channel.
- Channel 2: live audio/video stream (concatenated 32-byte AV headers and data).
- Channel 3: observed separate audio-related channel; not used by the native
  server.

IOCTRL frame on channel 0:

- 24-byte little-endian header:
  - magic `88 88 76 76` (`0x76768888`)
  - payload length u32
  - command ID u32
  - 12 bytes reserved/zero
- Commands used by the native server:
  - `0x10` login: 72-byte payload; password bytes `0..63` (zero padded), share
    flag at byte `64`, user ID u32 at bytes `68..71`.
  - `0x01` live start: 20-byte payload; resolution u32, stream type u32 (`2` =
    audio+video), sub-channel u32 (`0`), 8 bytes zero.
  - `0x03` live stop: 4 zero bytes.
  - `0x1001` PTZ command: 8 bytes `[direction, 8, 0, 0, 0, speed, channel, 0]`.
    Upstream `ppcs` sets byte 6 to `speed`; preserved for parity.
  - `0x1008` set PTZ position: u32 channel, i16 x, i16 y.
  - `0x100E` go to origin/home: u32 value.
  - `0x0370` set video mode: u32 channel, byte mode (`0` normal, `3` 180-degree
    flip), reserved.
- Responses observed:
  - login: command `0x10` with 12-byte payload, first byte `0` = success.
  - live start: command `0x02` with 24-byte payload:
    `codec u32, width u32, height u32, audio_codec u32, result u32, extra u32`.
    Tested camera returned codec `3` (H.264), `1280x720`, audio `82` (G.711A),
    result `0`.

## AV frames on channel 2

32-byte little-endian header:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | flag |
| 4 | 4 | payload length |
| 8 | 4 | PTS (milliseconds) |
| 12 | 4 | frame type |
| 16 | 4 | frame count |
| 20 | 4 | online count |
| 24 | 4 | codec ID |
| 28 | 4 | reserved/sub |

Observed flags and codecs:

- `0x19860FF1` - normal video frame
- `0x19860518` - first/start video frame
- `0x19860FF2` - audio frame
- `0x19860520` - target frame flag (seen in the Android app, not required by the
  native server)
- codec `3` - H.264 Annex-B; codec `5` - H.265; codec `82` - G.711A

Observed camera behavior: H.264 Main 1280x720 at 15 fps, IDRs about every 3
seconds; G.711A 8 kHz audio in 320-byte frames.

## RTP / RTSP mapping in `v360-rtsp-native`

- Video: RTP payload type 96, 90 kHz timestamp (`pts_ms * 90`), marker on the
  final packet of an access unit. NALs <= 1400 bytes are sent as single-NAL
  packets; larger NALs use FU-A (type 28).
- Audio: RTP payload type 8 (PCMA), 8 kHz timestamp (`pts_ms * 8`), chunks up to
  1400 bytes.
- SDP advertises `H264/90000` with `sprop-parameter-sets` from the latest
  SPS/PPS, and `PCMA/8000` when audio is enabled.
- Every IDR is made self-contained: cached SPS/PPS are prepended if the camera
  frame omitted them.
- New RTSP clients wait for the next keyframe (up to ~3 seconds).
- RTSP supports TCP interleaved and UDP; interleaved channels are allocated per
  client so audio cannot collide with video when a client requests `0-1` for both.
- HTTP status counters count H.264 video frames from the first keyframe onward.

## LED / IR / white-light commands

The V360 Pro 7.3.0 APK exposes several light-related IOCTRL commands in
`ppcs.sdk.cmd.CMD` and `ppcs.sdk.P2pSDK`.

### Camera LED and warning LED

- `IOCTRL_GET_LED_STATE` - request `1289` (`0x0509`), response `1290` (`0x050a`);
  request payload is one zero byte; response payload byte 0 is `status`.
- `IOCTRL_SET_LED_STATE` - request `1291` (`0x050b`), response `1292` (`0x050c`);
  request payload is one byte (`0`/`1`); response payload byte 0 is `status`.
  The app's `DeviceLedSettingFragment` calls `setLedStatus(1)` when the switch is
  enabled and `setLedStatus(0)` when disabled.
- `IOTYPE_USER_IPCAM_GET_WARN_LED` - request `33030` (`0x8106`), response `33031`
  (`0x8107`); request payload is four zero bytes; response payload has
  `openSwitch` u32 at `0..4` and `secs` u32 at `4..8`. No corresponding set
  method was found in `P2pSDK`.
- Test camera result: `GET /api/led`, `POST /api/led`, and `GET /api/warn-led`
  all timed out waiting for the response command. This unit does not answer
  those LED IOCTRLs, so LED state/warning-LED control is not usable on it.

### Double-light mode (IR / color / AI / off)

- `IOTYPE_USER_IPCAM_GET_DOUBLE_LIGHT_MODE` - request `33124` (`0x8164`),
  response `33125` (`0x8165`); request payload is four zero bytes.
  Response payload (from the APK response constructor):
  - `mode` u32 at `0..4`
  - `enDimLight` u8 at `4`: bit 7 = device supports dim light, bit 0 = dim light
    is open
  - `brightness` u8 at `5`
  - two reserved bytes at `6..8`
- `IOTYPE_USER_IPCAM_SET_DOUBLE_LIGHT_MODE` - request `33126` (`0x8166`),
  response `33127` (`0x8167`); request payload is 8 bytes:
  - `mode` i32/u32 at `0..4`
  - `enDimLight` u8 at `4`
  - `brightness` u8 at `5`
  - two zero bytes at `6..8`
  - response payload has `result` u32 at `0..4` (`0` = success)
- Mode values recovered from `DeviceLightModeFragment`:
  - `1` = black-and-white / IR
  - `2` = all-color / white light
  - `3` = AI / smart light
  - `4` = black-and-white with dim-light option
  - `5` = close/off
  - `20` = smart light (new/small-device UI)
  - `21` = white light (new/small-device UI)
  - `22` = off (new/small-device UI)
- Dim-light flag values used by the app: `-128` (`0x80`) when dim-light is not
  selected, `-127` (`0x81`) when selected and supported.
- Test camera result:
  - initial `GET /api/light`: `mode=3` (AI smart), `en_dim_light=0`,
    `brightness=0`, `support_dim_light=false`
  - `POST /api/light {"mode":"ir"}` -> `result=0`; next GET `mode=1`; snapshot
    was monochrome IR
  - `POST /api/light {"mode":"color","brightness":1}` -> `result=0`; next GET
    `mode=2`; snapshot had color/white-light output
  - `POST /api/light {"mode":"off"}` -> `result=0`; next GET after ~0.9 s
    reported `mode=3` again, so the camera reverted in the dark test environment
  - restoring `mode=3` -> `result=0`; next GET `mode=3`; snapshot returned to
    the original AI/IR view

### Timed white-light schedule and other light commands

- `IOTYPE_USER_GET_WHITE_LIGHT_EN` - request `33256` (`0x81e8`), response `33257`
  (`0x81e9`); request is four zero bytes.
  Response payload: 84 bytes of weekday half-hour enables, `enable` u32 at
  `84..88`, `result` u32 at `88..92`.
- `IOTYPE_USER_SET_WHITE_LIGHT_EN` - request `33254` (`0x81e6`), response `33255`
  (`0x81e7`); request is 84 bytes of packed time-protection nibbles plus
  `enable` u32 at `84..88`; response has `result` u32 at `0..4`.
- Other APK light commands include `IOTYPE_USER_PET_LED`, `ROAD_LAMP_HIGHLIGHT`,
  `ROAD_LAMP_LOWLIGHT`, and `ROAD_LAMP_TIME` getters/setters. These are for
  other camera/product variants and are not exposed by `v360-rtsp-native`.

## Windows-specific finding

On Windows, a PPCS UDP socket bound to `0.0.0.0:0` did not receive the camera's
PunchPkt reply. Binding the socket to the local IPv4 interface selected by a UDP
route probe to the camera, and also sending the LAN search to the subnet
broadcast address, made the handshake work reliably. This change is in
`ppcs/src/session.rs::connect_direct` and `handshake`.

## Verification highlights

- Live native binary against a V360 Pro / FH8616-family camera:
  - RTSP/TCP and RTSP/UDP: ffmpeg decoded 30 frames in a 2-second run,
    H.264 Main 1280x720 at 15 fps plus PCMA 8000 Hz audio.
  - `GET /api/status`: returned configured DID, `1280x720`, live counters,
    ~15 fps, streaming bitrate.
  - `POST /api/video/mode`: `flip` visibly rotated the image 180 degrees;
    `normal` restored it.
  - PTZ API commands returned `{"ok":true}`; physical motion could not be
    observed because the test camera's pan/tilt motor was disconnected.
  - `GET /api/light` returned the current AI mode; `POST /api/light` switched to
    IR (`mode=1`) and color/white light (`mode=2`) with `result=0`, confirmed by
    the next GET and RTSP snapshots; mode `3` was restored at the end.
  - LED state (`/api/led`) and warning-LED (`/api/warn-led`) commands timed out
    on this camera, so those IOCTRLs are not supported by this unit.
- Synthetic PPCS responder:
  - RTSP/TCP and RTSP/UDP decoded with ffmpeg.
  - `dump` wrote 25 decoded 1280x720 frames (1,623,475 bytes).
  - QR decoder recovered a generated AES-128-ECB payload.
- The native process used about 4.7 MB working set on Windows with the synthetic
  720p stream.

## Safety notes

- This work is for cameras you own or are authorized to test.
- Do not commit `v360_rtsp.json`, extracted `device_info` rows, QR payloads,
  firmware dumps, or captured private video.
- Keep RTSP/HTTP ports on a trusted LAN; the native server has no authentication.
