#!/bin/bash
# Staged DMG exact-name selection — the single source of the name
# scripts/build-dmg.sh produces and scripts/upgrade-gui.sh resolves.
# Never a glob: tauri names its images by version and nothing else cleans
# old ones out, so a glob ships whatever is lying around
#.
#
# build-dmg.sh runs from the repo root (it cds there first);
# upgrade-gui.sh keeps its caller's CWD and invokes this in a repo-root
# subshell.

staged_product_name() {
    node -p "require('./src-tauri/tauri.conf.json').productName"
}

staged_bundle_identifier() {
    node -p "require('./src-tauri/tauri.conf.json').identifier"
}

staged_dmg_path() {
    local app_version product_name dmg_arch
    app_version="$(node -p "require('./package.json').version")"
    product_name="$(staged_product_name)"
    case "$(uname -m)" in
        arm64)  dmg_arch=aarch64 ;;
        x86_64) dmg_arch=x64 ;;
        *) echo "Error: unsupported architecture $(uname -m) for DMG naming." >&2; return 1 ;;
    esac
    printf 'target/release/bundle/dmg/%s_%s_%s.dmg\n' "$product_name" "$app_version" "$dmg_arch"
}
