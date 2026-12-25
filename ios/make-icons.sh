#!/bin/sh
# Regenerate ios/icons/*.png from data/rivt.svg (macOS only; needs Xcode CLT).
# The results are checked in so builds don't depend on this script.
#
# iOS rounds the corners itself and wants an opaque square, so the SVG's tile
# (224 of its 256 units) fills the image, without its border.
set -e
cd "$(dirname "$0")"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p icons
grep -v '<rect x="16" y="16"' ../data/rivt.svg > "$TMP/rivet.svg"

swift - "$TMP/rivet.svg" "$PWD/icons" <<'EOF'
import AppKit

let svgPath = CommandLine.arguments[1]
let outDir = CommandLine.arguments[2]
guard let svg = NSImage(contentsOfFile: svgPath) else { fatalError("cannot load \(svgPath)") }

func write(_ px: Int, _ name: String) {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px,
                               bitsPerSample: 8, samplesPerPixel: 3, hasAlpha: false,
                               isPlanar: false, colorSpaceName: .deviceRGB,
                               bytesPerRow: 0, bitsPerPixel: 32)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    // The tile's colour in the SVG: #1e1e2e
    NSColor(deviceRed: 0x1e / 255.0, green: 0x1e / 255.0, blue: 0x2e / 255.0, alpha: 1).setFill()
    NSRect(x: 0, y: 0, width: px, height: px).fill()
    let side = Double(px) * 256 / 224
    let off = (Double(px) - side) / 2
    svg.draw(in: NSRect(x: off, y: off, width: side, height: side),
             from: .zero, operation: .sourceOver, fraction: 1.0)
    NSGraphicsContext.restoreGraphicsState()
    try! rep.representation(using: .png, properties: [:])!
        .write(to: URL(fileURLWithPath: "\(outDir)/\(name).png"))
}

write(120, "AppIcon60x60@2x")            // iPhone
write(180, "AppIcon60x60@3x")
write(152, "AppIcon76x76@2x~ipad")       // iPad
write(167, "AppIcon83.5x83.5@2x~ipad")   // iPad Pro
EOF
echo "wrote $(pwd)/icons"
