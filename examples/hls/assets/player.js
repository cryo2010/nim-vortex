// Plays the playlist named in the URL's fragment, which browsers send to nobody.
const video = document.getElementById('video')
const status = document.getElementById('status')
let hls

function play() {
  const url = location.hash.slice(1)
  if (!url.startsWith('/play/')) return
  hls?.destroy()
  if (Hls.isSupported()) {
    hls = new Hls()
    hls.on(Hls.Events.LEVEL_SWITCHED, (_, { level }) => {
      const { height, bitrate } = hls.levels[level]
      status.textContent = `${height}p, ${Math.round(bitrate / 1000)} kbit/s`
    })
    hls.on(Hls.Events.ERROR, (_, { fatal, type, details }) => {
      status.textContent = details
      if (!fatal) return
      if (type === Hls.ErrorTypes.MEDIA_ERROR) hls.recoverMediaError()
      else setTimeout(play, 2000)
    })
    hls.loadSource(url)
    hls.attachMedia(video)
  } else {
    video.src = url // Safari on iOS plays HLS by itself
  }
}

addEventListener('hashchange', play)
play()
