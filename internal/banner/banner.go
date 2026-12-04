package banner

const art = `
   ___ _ __   __ _ _ __| | __
  / __| '_ \ / _` + "`" + ` | '__| |/ /
  \__ \ |_) | (_| | |  |   <
  |___/ .__/ \__,_|_|  |_|\_\
      |_|
`

func Render(version string, color bool) string {
	tag := "        github.com/fecailabs  v" + version
	if color {
		return "\x1b[35m" + art + "\x1b[0m\x1b[90m" + tag + "\x1b[0m\n"
	}
	return art + tag + "\n"
}
