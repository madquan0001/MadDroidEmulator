import Foundation
import MadDroidDomain
import Metal
import MetalKit
import simd

private struct ViewportUniforms {
    var scale: SIMD2<Float>
    var rotationMode: Int32
}

public final class MetalDisplayRenderer: NSObject, MTKViewDelegate {
    public let device: MTLDevice
    public let frameRing: FrameBufferRing
    public var orientation: DisplayOrientation = .portrait

    private let commandQueue: MTLCommandQueue
    private let pipelineState: MTLRenderPipelineState

    public init(pixelFormat: MTLPixelFormat = .bgra8Unorm) throws {
        guard let metalDevice = MTLCreateSystemDefaultDevice() else {
            throw MadDroidError.metalInitializationFailed(reason: "No Metal GPU device available on this host")
        }
        guard let queue = metalDevice.makeCommandQueue() else {
            throw MadDroidError.metalInitializationFailed(reason: "Failed to create Metal command queue")
        }

        let resourceBundle = ResourceBundleLocator().resolveBundle(
            named: "MadDroidEmulator_MadDroidRenderer",
            fallbackModuleBundle: .module
        )
        guard let shaderURL = resourceBundle.url(forResource: "DisplayQuad", withExtension: "metal") else {
            throw MadDroidError.metalInitializationFailed(reason: "Missing DisplayQuad.metal shader resource in MadDroidRenderer bundle")
        }

        let shaderSource: String
        do {
            shaderSource = try String(contentsOf: shaderURL, encoding: .utf8)
        } catch {
            throw MadDroidError.metalInitializationFailed(
                reason: "Failed to read DisplayQuad.metal: \(error.localizedDescription)"
            )
        }

        let library: MTLLibrary
        do {
            library = try metalDevice.makeLibrary(source: shaderSource, options: nil)
        } catch {
            throw MadDroidError.metalInitializationFailed(
                reason: "Failed to compile DisplayQuad.metal shader library: \(error.localizedDescription)"
            )
        }

        guard let vertexFn = library.makeFunction(name: "maddroidQuadVertex"),
              let fragmentFn = library.makeFunction(name: "maddroidQuadFragment") else {
            throw MadDroidError.metalInitializationFailed(reason: "Missing vertex/fragment functions in DisplayQuad.metal")
        }

        let descriptor = MTLRenderPipelineDescriptor()
        descriptor.vertexFunction = vertexFn
        descriptor.fragmentFunction = fragmentFn
        descriptor.colorAttachments[0].pixelFormat = pixelFormat

        let state: MTLRenderPipelineState
        do {
            state = try metalDevice.makeRenderPipelineState(descriptor: descriptor)
        } catch {
            throw MadDroidError.metalInitializationFailed(
                reason: "Failed to build MTLRenderPipelineState: \(error.localizedDescription)"
            )
        }

        self.device = metalDevice
        self.commandQueue = queue
        self.pipelineState = state
        self.frameRing = FrameBufferRing(device: metalDevice)
        super.init()
    }

    public func mtkView(_ view: MTKView, drawableSizeWillChange size: CGSize) {}

    public func draw(in view: MTKView) {
        guard let drawable = view.currentDrawable,
              let renderPass = view.currentRenderPassDescriptor,
              let commandBuffer = commandQueue.makeCommandBuffer(),
              let encoder = commandBuffer.makeRenderCommandEncoder(descriptor: renderPass) else {
            return
        }

        if let texture = frameRing.latestTexture() {
            let drawableWidth = max(Float(view.drawableSize.width), 1.0)
            let drawableHeight = max(Float(view.drawableSize.height), 1.0)
            let texWidth: Float
            let texHeight: Float
            let rotationCode: Int32

            switch orientation {
            case .portrait:
                texWidth = Float(texture.width)
                texHeight = Float(texture.height)
                rotationCode = 0
            case .landscapeLeft:
                texWidth = Float(texture.height)
                texHeight = Float(texture.width)
                rotationCode = 1
            case .landscapeRight:
                texWidth = Float(texture.height)
                texHeight = Float(texture.width)
                rotationCode = 2
            }

            let drawableAspect = drawableWidth / drawableHeight
            let textureAspect = texWidth / texHeight
            let scale: SIMD2<Float>
            if textureAspect > drawableAspect {
                scale = SIMD2<Float>(1.0, drawableAspect / textureAspect)
            } else {
                scale = SIMD2<Float>(textureAspect / drawableAspect, 1.0)
            }

            var uniforms = ViewportUniforms(scale: scale, rotationMode: rotationCode)
            encoder.setRenderPipelineState(pipelineState)
            encoder.setVertexBytes(&uniforms, length: MemoryLayout<ViewportUniforms>.stride, index: 0)
            encoder.setFragmentTexture(texture, index: 0)
            encoder.drawPrimitives(type: .triangleStrip, vertexStart: 0, vertexCount: 4)
        }

        encoder.endEncoding()
        commandBuffer.present(drawable)
        commandBuffer.commit()
    }
}
