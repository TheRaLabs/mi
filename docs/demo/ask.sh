#!/usr/bin/env bash
# Records docs/demo/ask.tape and the dialog it opens, together (macOS, from the repo root).
#
#   bash docs/demo/setup.sh --no-key
#   bash docs/demo/ask.sh                  # type any throwaway value when the dialog opens
#   bash docs/demo/ask.sh cut SECONDS      # the terminal take's time to cut the dialog in at
#
# Type a made-up value: it goes to postman-echo.com. Never a real key.
set -euo pipefail
cd "$(dirname "$0")/../.."
D=docs/demo T=docs/demo/ask-take
if [[ ${1:-} != cut ]]; then
  rm -rf "$T" && mkdir -p "$T"
  .venv/bin/python $D/film_dialog.py "$T/dialog" &
  trap "kill $! 2>/dev/null || true" EXIT   # or a failed take would film the next dialog
  vhs $D/ask.tape
  wait $!
  echo "now find the cut in $D/ask-terminal.mp4, just before the answer appears: ask.sh cut SECONDS"
  exit 0
fi
at=${2:?the time to cut at, in seconds}
# The dialog, over the terminal's last frame before the cut, dimmed; then the terminal again.
size=$(ffprobe -v error -select_streams v -show_entries stream=width,height -of csv=p=0:s=x $D/ask-terminal.mp4)
ffmpeg -v error -y -f concat -i "$T/dialog/times.txt" -vf "fps=25,scale=-2:680:flags=lanczos,format=yuv420p" "$T/dialog.mp4"
ffmpeg -v error -y -ss "$at" -i $D/ask-terminal.mp4 -frames:v 1 "$T/still.png"
ffmpeg -v error -y -i $D/ask-terminal.mp4 -loop 1 -framerate 25 -i "$T/still.png" -i "$T/dialog.mp4" -filter_complex "
  [0:v]fps=25,setsar=1,split[a][b];
  [a]trim=0:$at,setpts=PTS-STARTPTS[before]; [b]trim=$at,setpts=PTS-STARTPTS[after];
  [1:v]scale=$size,eq=brightness=-0.12,setsar=1[dim];
  [dim][2:v]overlay=(W-w)/2:(H-h)/2:shortest=1,setsar=1[asked];
  [before][asked][after]concat=n=3:v=1,format=yuv420p[v]" -map "[v]" -movflags +faststart $D/mi-ask.mp4
ffmpeg -v error -y -i $D/mi-ask.mp4 -vf "fps=12,scale=1000:-1:flags=lanczos,split[a][b];[a]palettegen=stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle" $D/mi-ask.gif
ls -la $D/mi-ask.*
