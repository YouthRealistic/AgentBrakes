# Picks the Python interpreter. It does not run by itself: it is sourced (`. file`) by every part of the package
# that starts Python (the gates, the checks, the installers). The entry hook (`hook-shim.sh`) carries its own copy of
# the function, because it must not read a package file before the fingerprint check.
#
# -- Why not just `python3` ---------------------------------------------------------------------------------
# On Windows the installer from python.org gives `python` and `py`, not `python3`; and `python3` still EXISTS on
# the PATH there as a shop stub that prints one word and fails. So `command -v python3` proves nothing: the only
# honest test is to start the interpreter. The first of `python3`, `python`, `py -3` that starts and is Python 3 wins.
#
# pick_python   sets the array PY (call it as "${PY[@]}" -B script.py ...); returns 1 when none starts.
# It also turns on Python's UTF-8 mode for every child: the gates print check marks and crosses, and a Windows
# console code page would otherwise turn them into garbage or an encoding error.
pick_python() {
  local probe='import sys; sys.exit(0 if sys.version_info[0] == 3 else 1)'
  if python3 -c "$probe" >/dev/null 2>&1; then PY=(python3)
  elif python -c "$probe" >/dev/null 2>&1; then PY=(python)
  elif py -3 -c "$probe" >/dev/null 2>&1; then PY=(py -3)
  else PY=(); return 1
  fi
  export PYTHONUTF8=1
}
