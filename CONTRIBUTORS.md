# Contributors

## Upstream project

- **Alexey Denisov** ([@alexeyden](https://github.com/alexeyden)) - author of
  [ppcs2rtsp](https://github.com/alexeyden/ppcs2rtsp). Original `ppcs` protocol
  crate, `ppcs-proxy` GStreamer RTSP/HTTP proxy, protocol reverse engineering, and
  upstream documentation. The upstream README notes that most of the upstream code
  was generated with Claude Code; that note is preserved in `README.upstream.md`.

## This fork

- **rughinnit** ([@rughinnit](https://github.com/rughinnit)) - fork maintainer.
  Native Rust `v360-rtsp-native` server (no GStreamer), RTSP/RTP over TCP and UDP,
  G.711A audio, HTTP status/PTZ/video-mode API, ONVIF Device/Media/PTZ/Imaging
  services with WS-Discovery, full V360 Pro 7.3.0 light-control feature map
  (double-light, white-light schedule, road lamp, pet LED, warning LED), stale
  session detection/internal reconnect, raw H.264 dump, QR password decoder,
  Windows LAN interface binding fix in `ppcs`, protocol findings, and
  live/synthetic verification.

## Prior work and protocol references

- [Andymas82/QianNiao-FH8616-Camera-Research](https://github.com/Andymas82/QianNiao-FH8616-Camera-Research)
  - FH8616 hardware/firmware notes, RTSP/ONVIF observations.
- [GainSec/Super-Awesome-AI-Driver](https://github.com/GainSec/Super-Awesome-AI-Driver)
  - V360 Pro / CloudBirds Android bridge and application-level PPCS command
    details used during analysis.
- [magicus/pppp-dissector](https://github.com/magicus/pppp-dissector) and
  Wladimir Palant's CS2/PPPP protocol overview - public PPPP protocol background.
