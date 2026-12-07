#!/usr/bin/env bash
# Sourced by the installers (insurance/install.sh and others built on it); not run on its own.
#
# approve_fingerprint TARGET FINGERPRINT FLAG SUMMARY
#   Records FINGERPRINT as approved in the local git config of TARGET (what the commit hook checks), but only when
#   the person is really at the keyboard: stdin and stdout are a live terminal, and they typed the word approve.
#   FLAG=1 (the installer's --approve) approves without a terminal, on purpose (your own CI).
#   No terminal and no flag: nothing is written; the function prints "installed, NOT approved yet" and the one command
#   the owner runs. Returns 0 if the fingerprint was approved, 1 if not.
#
# A terminal is protection against an accident, not a lock: a script can fake one. The real protection is the
# agent guard (it asks before an installer runs and refuses to write the approval) and that the approval lives in
# the git folder, outside the working copy.
approve_fingerprint() {
  local target="$1" fingerprint="$2" flag="$3" summary="$4" answer=""
  if [ "$flag" = 1 ]; then
    git -C "$target" config --local --add insurance.trusted "$fingerprint"
    echo "✓ approved with --approve (fingerprint ${fingerprint:0:12}…)"
    return 0
  fi
  if [ -t 0 ] && [ -t 1 ]; then
    echo
    printf '%s\n' "$summary"
    printf 'Type the word approve to approve it (anything else leaves it unapproved): '
    read -r answer || answer=""
    if [ "$answer" = "approve" ]; then
      git -C "$target" config --local --add insurance.trusted "$fingerprint"
      echo "✓ approved (fingerprint ${fingerprint:0:12}…)"
      return 0
    fi
  fi
  echo "⚠ installed, NOT approved yet: the commit hook stops every commit until the owner approves."
  echo "  Look at what runs at commit time, then approve once, in your own terminal:"
  echo "    git -C \"$target\" config --local --add insurance.trusted $fingerprint"
  echo "  (or run this installer again in a terminal, or with --approve in your own CI)"
  return 1
}
