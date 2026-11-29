#!/usr/bin/env bash
# Pushes packaging/aur/PKGBUILD to the AUR as `gitx-git`.
# Needs an AUR account with your SSH key. Usage: packaging/aur/publish.sh "commit message"
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
msg=${1:-"Update gitx-git"}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git clone -q ssh://aur@aur.archlinux.org/gitx-git.git "$work/gitx-git"
cp "$here/PKGBUILD" "$work/gitx-git/PKGBUILD"
cd "$work/gitx-git"
makepkg --printsrcinfo > .SRCINFO
git add PKGBUILD .SRCINFO
if git diff --cached --quiet; then
  echo "AUR gitx-git is already up to date"
  exit 0
fi
git commit -qm "$msg"
git push -q origin HEAD:master
echo "Published https://aur.archlinux.org/packages/gitx-git"
