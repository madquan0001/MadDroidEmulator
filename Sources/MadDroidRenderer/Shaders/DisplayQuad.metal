#include <metal_stdlib>
using namespace metal;

struct QuadVertexOut {
    float4 position [[position]];
    float2 texCoord;
};

struct ViewportUniforms {
    float2 scale;
    int rotationMode;
};

vertex QuadVertexOut maddroidQuadVertex(
    uint vertexID [[vertex_id]],
    constant ViewportUniforms& uniforms [[buffer(0)]]
) {
    constexpr float2 positions[4] = {
        float2(-1.0, -1.0),
        float2( 1.0, -1.0),
        float2(-1.0,  1.0),
        float2( 1.0,  1.0)
    };
    constexpr float2 uvs[4] = {
        float2(0.0, 1.0),
        float2(1.0, 1.0),
        float2(0.0, 0.0),
        float2(1.0, 0.0)
    };

    float2 pos = positions[vertexID] * uniforms.scale;
    float2 uv = uvs[vertexID];

    if (uniforms.rotationMode == 1) {
        uv = float2(uv.y, 1.0 - uv.x);
    } else if (uniforms.rotationMode == 2) {
        uv = float2(1.0 - uv.y, uv.x);
    }

    QuadVertexOut out;
    out.position = float4(pos, 0.0, 1.0);
    out.texCoord = uv;
    return out;
}

fragment float4 maddroidQuadFragment(
    QuadVertexOut in [[stage_in]],
    texture2d<float> sourceTexture [[texture(0)]]
) {
    constexpr sampler linearSampler(
        coord::normalized,
        address::clamp_to_edge,
        filter::linear
    );
    float4 color = sourceTexture.sample(linearSampler, in.texCoord);
    return float4(color.rgb, 1.0);
}
