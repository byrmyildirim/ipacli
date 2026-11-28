#!/bin/sh
# ipacli installer for Open Minis (Alpine aarch64).
# One line in Open Minis's terminal:
#   wget -qO- https://raw.githubusercontent.com/byrmyildirim/ipacli/main/install.sh | sh
set -eu

REPO="${IPACLI_REPO:-byrmyildirim/ipacli}"
URL="https://github.com/$REPO/releases/latest/download"
BIN_DIR="$HOME/.ipacli/bin"

case "$(uname -m)" in
    aarch64|arm64) ;;
    *) echo "ipacli iPhone/iPad uzerindeki Open Minis (aarch64) icinde calisir; bu sistem: $(uname -m)."; exit 1 ;;
esac

fetch() {
    if command -v wget >/dev/null 2>&1; then wget -qO "$2" "$1"; else curl -fsSL -o "$2" "$1"; fi
}

mkdir -p "$BIN_DIR"
NEW="$BIN_DIR/.ipacli.new"
echo "ipacli indiriliyor..."
fetch "$URL/ipacli-aarch64" "$NEW" || { echo "Indirme basarisiz. Internet baglantinizi kontrol edin."; exit 1; }
fetch "$URL/ipacli-aarch64.sha256" "$NEW.sha256" || { echo "Checksum indirilemedi."; rm -f "$NEW"; exit 1; }

want="$(cut -d' ' -f1 "$NEW.sha256")"
have="$(sha256sum "$NEW" | cut -d' ' -f1)"
rm -f "$NEW.sha256"
if [ "$want" != "$have" ]; then
    rm -f "$NEW"
    echo "SHA-256 dogrulamasi basarisiz; kurulum iptal edildi."
    exit 1
fi

chmod 755 "$NEW"
mv -f "$NEW" "$BIN_DIR/ipacli"

LINK=""
for dir in /usr/local/bin /usr/bin; do
    if [ -d "$dir" ] && [ -w "$dir" ]; then
        ln -sf "$BIN_DIR/ipacli" "$dir/ipacli" && ln -sf "$BIN_DIR/ipacli" "$dir/pamir" && LINK="$dir/pamir" && break
    fi
done

echo "Kuruldu: $("$BIN_DIR/ipacli" --version)"
if [ -z "$LINK" ]; then
    echo "PATH'e ekleyin:  export PATH=\"\$HOME/.ipacli/bin:\$PATH\""
fi
echo ""
echo "Baslangic adimlari:"
echo "  1) ipacli pair                  # Cihazi eslestir (LocalDevVPN acik olmali)"
echo "  2) ipacli login                 # Apple ID ile giris yap"
echo "  3) ipacli install uygulama.ipa  # IPA imzala ve kur"
