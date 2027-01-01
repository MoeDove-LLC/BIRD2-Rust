#!/bin/sh
# Text of a release: tools/release_notes.sh TAG SHA256SUMS
set -eu
tag=$1 sums=$2
repository=${GITHUB_REPOSITORY:-MoeDove-LLC/BIRD2-Rust}
cat <<EOF
替换 Debian 12 以上、Ubuntu 22.04 以上（amd64 和 arm64）已安装的 \`bird2\`，服务和 \`/etc/bird\` 保持不变：
Takes the place of the installed package \`bird2\` on Debian 12, Ubuntu 22.04 and newer (amd64 and arm64):

\`\`\`sh
gh release download $tag -R $repository -p "bird2-rust_*_\$(dpkg --print-architecture).deb" -p SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
sudo apt install ./bird2-rust_${tag#v}_\$(dpkg --print-architecture).deb
\`\`\`

退回原版 / back to the original: \`sudo bird2-rust off\` 或 / or \`sudo apt remove bird2-rust\`.
说明 / documentation: [docs/INSTALL.md](https://github.com/$repository/blob/$tag/docs/INSTALL.md)

### SHA-256

\`\`\`
$(cat "$sums")
\`\`\`
EOF
if previous=$(git describe --tags --abbrev=0 --match 'v*' "$tag^" 2>/dev/null); then
    printf '\n### Changes since %s\n\n' "$previous"
    git log --format='- %s' "$previous..$tag"
fi
