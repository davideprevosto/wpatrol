#!/bin/sh
# Builds the benchmark corpus: 50 WordPress sites as on a busy shared
# server, the same for the Go binary and the Rust prototype (ADR 0005).
#
# Usage: sh rust/bench/corpus.sh            (from anywhere in the repository)
#
# Output: rust/bench/corpus/ (git-ignored), rebuilt from scratch each time.
#   fixtures/          the 6 sites of dev/fixtures.sh (one compromised)
#   home/userNN/       44 more sites, each with its own mix of the 15 most
#                      installed wordpress.org plugins; user01 also has an
#                      uploads tree of 5,000 files
#   STATS              file counts and size, copied into RESULTS.md
#
# Downloads are cached in dev/.cache. Plugin versions are pinned so that
# the corpus can be rebuilt identically; the WordPress release is the one
# cached by dev/fixtures.sh. Every "malware" planted here is inert text that
# only looks like typical infections, as in dev/fixtures.sh.
set -eu

cd "$(dirname "$0")/../.."
OUT=rust/bench/corpus
CACHE=dev/.cache
mkdir -p "$CACHE"

# The 15 most installed plugins of wordpress.org on 2026-12-06 (browse=popular
# of the plugins API), with their current version on that day.
PLUGINS="elementor:4.4.2 wordpress-seo:29.0 contact-form-7:6.2.6 classic-editor:1.7.0
litespeed-cache:7.9.4 woocommerce:11.3.1 google-site-kit:1.193.0 akismet:5.7.2
wpforms-lite:2.0.5.3 wordfence:9.2.0 all-in-one-wp-migration:7.114 wp-mail-smtp:4.10.5
seo-by-rank-math:1.0.283 updraftplus:1.26.16 duplicate-post:4.7"

download() { # url file
	if [ ! -s "$CACHE/$2" ]; then
		echo "Downloading $1"
		curl -fsSL "$1" -o "$CACHE/$2.tmp"
		mv "$CACHE/$2.tmp" "$CACHE/$2"
	fi
}

rm -rf "$OUT"
mkdir -p "$OUT"

# 1. The sites of dev/fixtures.sh, which also caches the WordPress packages.
sh dev/fixtures.sh "$OUT/fixtures"

# 2. Plugins, unpacked once into a staging directory.
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
for p in $PLUGINS; do
	slug=${p%%:*}
	ver=${p#*:}
	download "https://downloads.wordpress.org/plugin/$slug.$ver.zip" "plugin-$slug.$ver.zip"
	unzip -q "$CACHE/plugin-$slug.$ver.zip" -d "$STAGE/plugins"
done
for loc in en_US it_IT; do
	mkdir -p "$STAGE/core-$loc"
	tar -xzf "$CACHE/wordpress-$loc.tar.gz" -C "$STAGE/core-$loc"
done

# 3. 44 more sites, classic layout, wp-config.php in the web root. Every
# fourth site uses the Italian package. Each site gets about half of the
# plugins, a different mix per site.
i=1
while [ "$i" -le 44 ]; do
	user=$(printf 'user%02d' "$i")
	web="$OUT/home/$user/public_html"
	loc=en_US
	[ $((i % 4)) -eq 0 ] && loc=it_IT
	mkdir -p "$OUT/home/$user"
	cp -R "$STAGE/core-$loc/wordpress" "$web"
	printf '<?php\n// Bench corpus: not a working configuration.\n' >"$web/wp-config.php"
	mkdir -p "$web/wp-content/uploads"
	printf '<?php\n// Silence is golden.\n' >"$web/wp-content/uploads/index.php"
	j=0
	for p in $PLUGINS; do
		slug=${p%%:*}
		if [ $(((i * 31 + j * 17) % 10)) -lt 5 ]; then
			rm -rf "${web:?}/wp-content/plugins/$slug" # akismet ships with WordPress
			cp -R "$STAGE/plugins/$slug" "$web/wp-content/plugins/$slug"
		fi
		j=$((j + 1))
	done
	i=$((i + 1))
done

# 4. Malware planted in plugins, for content-malware (inert text).
p7=$(find "$OUT/home/user07/public_html/wp-content/plugins" -mindepth 1 -maxdepth 1 -type d ! -name akismet | sort | head -n 1)
# shellcheck disable=SC2016 # literal PHP code
printf '<?php\n// wpatrol bench: inert sample of a backdoor\n@eval(base64_decode($_POST["wpatrol_bench"]));\n' >"$p7/class-loader-cache.php"
p23=$(find "$OUT/home/user23/public_html/wp-content/plugins" -mindepth 1 -maxdepth 1 -type d ! -name akismet | sort | head -n 1)
printf '/* wpatrol bench: inert sample of an injected script */\neval(atob("ZG9jdW1lbnQudGl0bGU="));\n' >"$p23/wpatrol-bench-helper.js"

# 5. An uploads tree of 5,000 media files in user01. Contents are slices of
# the WordPress package (compressed, so they look like media data), cut at
# fixed offsets: the tree is the same at every build.
U="$OUT/home/user01/public_html/wp-content/uploads"
SRC="$CACHE/wordpress-en_US.tar.gz"
srcsize=$(wc -c <"$SRC" | tr -d ' ')
k=1
while [ "$k" -le 5000 ]; do
	dir="$U/$((2015 + k % 12))/$(printf '%02d' $((k / 12 % 12 + 1)))"
	[ -d "$dir" ] || mkdir -p "$dir"
	case $((k % 5)) in
	0) name="photo-$k.png" magic='\211PNG\r\n\032\n' ;;
	1) name="photo-$k-150x150.jpg" magic='\377\330\377\340' ;;
	2) name="document-$k.pdf" magic='%%PDF-1.7\n' ;;
	3) name="banner-$k.webp" magic='RIFF\000\000\000\000WEBP' ;;
	*) name="photo-$k.jpg" magic='\377\330\377\341' ;;
	esac
	len=$((2048 + (k * 7919) % 98304))
	off=$((1 + (k * 104729) % (srcsize - len - 1)))
	{
		# shellcheck disable=SC2059 # the format is the magic number
		printf "$magic"
		tail -c +"$off" "$SRC" | head -c "$len"
	} >"$dir/$name"
	k=$((k + 1))
done
# Planted among the media (inert text).
mkdir -p "$U/2019/04" "$U/2021/08" "$U/2023/02" "$U/2024/06" "$U/2025/01"
printf '<?php // wpatrol bench: fake web shell\necho "inert";\n' >"$U/2019/04/wp-cache.php"
printf '<?php // wpatrol bench: fake payload\n' >"$U/2021/08/favicon_3c9e.ico"
printf 'jpeg' >"$U/2023/02/invoice.php.jpg"
printf 'AddHandler application/x-httpd-php .jpg\n' >"$U/2024/06/.htaccess"
printf 'GIF89a\001\000\001\000<?php echo "wpatrol bench: inert polyglot"; ?>\n' >"$U/2025/01/thumb.gif"

# 6. Statistics.
files=$(find "$OUT" -type f | wc -l | tr -d ' ')
php=$(find "$OUT" -type f -iname '*.php' | wc -l | tr -d ' ')
js=$(find "$OUT" -type f \( -iname '*.js' -o -iname '*.mjs' \) | wc -l | tr -d ' ')
uploads=$(find "$U" -type f | wc -l | tr -d ' ')
kb=$(du -sk "$OUT" | cut -f1)
wpver=$(sed -n "s/^\$wp_version = '\(.*\)';/\1/p" "$OUT/fixtures/classic/wp-includes/version.php")
sites=$(($(find "$OUT" -name wp-includes -type d -prune | wc -l)))
{
	echo "wordpress: $wpver (en_US, it_IT)"
	echo "sites: $sites"
	echo "files: $files"
	echo "php_files: $php"
	echo "js_files: $js"
	echo "uploads_tree_files: $uploads"
	echo "size_mib: $((kb / 1024))"
	echo "plugins: $(echo "$PLUGINS" | tr '\n' ' ')"
} >"$OUT/STATS"
cat "$OUT/STATS"
echo "Corpus ready in $OUT"
