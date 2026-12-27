import std/[strutils, unittest]
import ../src/m3u8

const media = """#EXTM3U
#EXT-X-VERSION:7
#EXT-X-TARGETDURATION:2
#EXT-X-MEDIA-SEQUENCE:7
#EXT-X-INDEPENDENT-SEGMENTS
#EXT-X-MAP:URI="init_0.mp4"
#EXTINF:2.000000,
00000007.m4s
#EXT-X-DISCONTINUITY
#EXTINF:1.500000,
00000008.m4s
#EXT-X-ENDLIST
"""

suite "playlists":
  test "a media playlist as ffmpeg writes it":
    let p = parsePlaylist(media)
    check not p.isMaster
    check p.sequence == 7
    check p.targetDuration == 2
    check p.independent and p.ended
    check p.segments.len == 2
    check p.segments[0].name == "00000007.m4s"
    check p.segments[1].init == "init_0.mp4"
    check p.segments[1].duration == 1.5
    check p.segments[1].discontinuity and not p.segments[0].discontinuity

  test "a master playlist, commas inside quotes included":
    let p = parsePlaylist("""#EXTM3U
#EXT-X-STREAM-INF:BANDWIDTH=3375900,RESOLUTION=1280x720,CODECS="avc1.64001f,mp4a.40.2"
v0/index.m3u8

#EXT-X-STREAM-INF:BANDWIDTH=515900,AVERAGE-BANDWIDTH=400000
v1/index.m3u8
""")
    check p.isMaster
    check p.renditions.len == 2
    check p.renditions[0].codecs == "avc1.64001f,mp4a.40.2"
    check p.renditions[1].variant == "v1"
    check p.renditions[1].averageBandwidth == 400000
    let text = renderMaster(p.renditions, "?dvr=1")
    check "CODECS=\"avc1.64001f,mp4a.40.2\"\nv0/index.m3u8?dvr=1\n" in text

  test "what it does not understand is refused":
    for text in ["", "junk", media.replace("#EXTINF:2.000000,\n", ""),
                 media.replace("2.000000", "nan"), media.replace("2.000000", "-1"),
                 media.replace("2.000000", "1e9"),
                 media.replace("00000007.m4s", "../7.m4s"),
                 media.replace("00000007.m4s", "http://x/7.m4s"),
                 media.replace("00000007.m4s", "a\"b.m4s"),
                 media.replace("00000007.m4s", "7.exe"),
                 media.replace("init_0.mp4", "/etc/passwd"),
                 media.replace("SEQUENCE:7", "SEQUENCE:-7"),
                 media.replace("TARGETDURATION:2", "TARGETDURATION:999999999999999"),
                 media.replace("SEQUENCE:7", "SEQUENCE:99999999999999999999"),
                 media.replace("#EXT-X-DISCONTINUITY", "#EXT-X-KEY:METHOD=NONE")]:
      checkpoint text
      expect ValueError: discard parsePlaylist(text)

  test "a live playlist":
    let segments = [
      Segment(msn: 4, obj: "a.m4s", init: "i.mp4", duration: 2),
      Segment(msn: 5, obj: "b.m4s", init: "i.mp4", duration: 2),
      Segment(msn: 6, obj: "c.m4s", init: "j.mp4", duration: 1, discontinuity: true)]
    check renderMedia(segments, 2, 3, true, false) == """#EXTM3U
#EXT-X-VERSION:7
#EXT-X-TARGETDURATION:2
#EXT-X-INDEPENDENT-SEGMENTS
#EXT-X-SERVER-CONTROL:CAN-BLOCK-RELOAD=YES
#EXT-X-MEDIA-SEQUENCE:4
#EXT-X-DISCONTINUITY-SEQUENCE:3
#EXT-X-MAP:URI="i.mp4"
#EXTINF:2.000000,
a.m4s
#EXTINF:2.000000,
b.m4s
#EXT-X-DISCONTINUITY
#EXT-X-MAP:URI="j.mp4"
#EXTINF:1.000000,
c.m4s
"""

  test "safe names":
    for name in ["v0", "00000001.m4s", "a_b-c.ts"]: check name.isSafeName
    for name in ["", ".", "..", ".part", "-x", "a/b", "a%2e", "a\0", "a\"",
                 "x".repeat(65)]:
      check not name.isSafeName
