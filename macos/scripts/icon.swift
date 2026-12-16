// Draw the app icon at each native size without third-party fonts or assets.
import AppKit

let output = URL(fileURLWithPath: CommandLine.arguments[1])
func rgb(_ value: Int) -> NSColor {
    NSColor(srgbRed: CGFloat(value >> 16) / 255, green: CGFloat((value >> 8) & 255) / 255,
            blue: CGFloat(value & 255) / 255, alpha: 1)
}
for size in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let pixels = size * scale
        let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: pixels, pixelsHigh: pixels,
                                      bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                      colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: bitmap)
        let ctx = NSGraphicsContext.current!.cgContext
        ctx.scaleBy(x: CGFloat(pixels) / 1024, y: CGFloat(pixels) / 1024)
        let tile = NSBezierPath(roundedRect: .init(x: 100, y: 100, width: 824, height: 824),
                                xRadius: 190, yRadius: 190)
        ctx.saveGState()
        ctx.setShadow(offset: .init(width: 0, height: -14), blur: 24, color: NSColor.black.withAlphaComponent(0.27).cgColor)
        rgb(0x211729).setFill()
        tile.fill()
        ctx.restoreGState()
        NSGradient(starting: rgb(0x181521), ending: rgb(0x45334D))!.draw(in: tile, angle: 80)
        NSColor.white.withAlphaComponent(0.17).setStroke()
        tile.lineWidth = 4
        tile.stroke()
        // The roof wraps the two curves of the fire.
        let roof = NSBezierPath()
        roof.move(to: .init(x: 242, y: 535))
        roof.line(to: .init(x: 512, y: 765))
        roof.line(to: .init(x: 782, y: 535))
        roof.lineWidth = 68
        roof.lineJoinStyle = .round
        roof.lineCapStyle = .round
        rgb(0xFFE5B6).setStroke()
        roof.stroke()
        let flame = NSBezierPath()
        flame.move(to: .init(x: 512, y: 240))
        flame.curve(to: .init(x: 370, y: 528), controlPoint1: .init(x: 333, y: 240), controlPoint2: .init(x: 279, y: 410))
        flame.curve(to: .init(x: 431, y: 432), controlPoint1: .init(x: 374, y: 482), controlPoint2: .init(x: 399, y: 448))
        flame.curve(to: .init(x: 495, y: 634), controlPoint1: .init(x: 488, y: 500), controlPoint2: .init(x: 518, y: 553))
        flame.curve(to: .init(x: 512, y: 240), controlPoint1: .init(x: 775, y: 440), controlPoint2: .init(x: 717, y: 240))
        flame.close()
        NSGradient(starting: rgb(0xF25836), ending: rgb(0xFFD479))!.draw(in: flame, angle: 90)
        let spark = NSBezierPath()
        spark.move(to: .init(x: 510, y: 260))
        spark.curve(to: .init(x: 530, y: 469), controlPoint1: .init(x: 378, y: 270), controlPoint2: .init(x: 496, y: 392))
        spark.curve(to: .init(x: 510, y: 260), controlPoint1: .init(x: 650, y: 333), controlPoint2: .init(x: 566, y: 260))
        rgb(0xFFF2C6).setFill()
        spark.fill()
        NSGraphicsContext.restoreGraphicsState()
        let suffix = scale == 2 ? "@2x" : ""
        let filename = "icon_\(size)x\(size)\(suffix).png"
        try bitmap.representation(using: .png, properties: [:])!.write(to: output.appendingPathComponent(filename))
    }
}
