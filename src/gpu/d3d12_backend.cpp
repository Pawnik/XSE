
#include "xse\d3d12_backend.hpp"

#include <d3dcompiler.h>

#include <iostream>
#include <iomanip>
#include <cstring>
#include <cstddef>
#include <limits>

namespace xse::gpu {

namespace {

struct Vertex {
    float x;
    float y;
    float r;
    float g;
    float b;
    float a;
};

constexpr Vertex TRIANGLE_VERTICES[] = {
    {  0.0f,  0.65f, 1.0f, 0.1f, 0.1f, 1.0f },
    {  0.65f, -0.55f, 0.1f, 1.0f, 0.1f, 1.0f },
    { -0.65f, -0.55f, 0.1f, 0.3f, 1.0f, 1.0f }
};

void PrintHRESULT(const wchar_t* operation, HRESULT hr) {
    std::wcerr
        << operation
        << L" failed: 0x"
        << std::hex
        << static_cast<unsigned long>(hr)
        << L'\n';
}

}

D3D12Backend::~D3D12Backend() {
    WaitForGpu();

    if (fenceEvent_) {
        CloseHandle(fenceEvent_);
    }

    if (vertexBuffer_) vertexBuffer_->Release();
    if (pipelineState_) pipelineState_->Release();
    if (rootSignature_) rootSignature_->Release();

    if (commandList_) commandList_->Release();

    for (UINT i = 0; i < FRAME_COUNT; ++i) {
        if (renderTargets_[i]) renderTargets_[i]->Release();
        if (commandAllocators_[i]) commandAllocators_[i]->Release();
    }

    if (rtvHeap_) rtvHeap_->Release();
    if (fence_) fence_->Release();
    if (swapChain_) swapChain_->Release();
    if (commandQueue_) commandQueue_->Release();
    if (device_) device_->Release();
    if (factory_) factory_->Release();
}

bool D3D12Backend::WaitForGpu() {
    if (!commandQueue_ || !fence_ || !fenceEvent_) {
        return true;
    }

    const UINT64 value = ++fenceValue_;

    HRESULT hr = commandQueue_->Signal(fence_, value);

    if (FAILED(hr)) {
        PrintHRESULT(L"Command queue Signal", hr);
        return false;
    }

    if (fence_->GetCompletedValue() < value) {
        hr = fence_->SetEventOnCompletion(value, fenceEvent_);

        if (FAILED(hr)) {
            PrintHRESULT(L"Fence SetEventOnCompletion", hr);
            return false;
        }

        const DWORD waitResult =
            WaitForSingleObject(fenceEvent_, INFINITE);

        if (waitResult != WAIT_OBJECT_0) {
            std::wcerr << L"GPU fence wait failed.\n";
            return false;
        }
    }

    return true;
}

bool D3D12Backend::CreateRenderTargets() {
    D3D12_CPU_DESCRIPTOR_HANDLE handle =
        rtvHeap_->GetCPUDescriptorHandleForHeapStart();

    for (UINT i = 0; i < FRAME_COUNT; ++i) {
        HRESULT hr = swapChain_->GetBuffer(
            i,
            __uuidof(ID3D12Resource),
            reinterpret_cast<void**>(&renderTargets_[i])
        );

        if (FAILED(hr)) {
            PrintHRESULT(L"SwapChain GetBuffer", hr);
            return false;
        }

        device_->CreateRenderTargetView(
            renderTargets_[i],
            nullptr,
            handle
        );

        handle.ptr += rtvDescriptorSize_;
    }

    return true;
}

bool D3D12Backend::ResizeSwapChain(UINT width, UINT height) {
    if (width == 0 || height == 0) {
        return true;
    }

    if (!WaitForGpu()) {
        return false;
    }

    for (UINT i = 0; i < FRAME_COUNT; ++i) {
        if (renderTargets_[i]) {
            renderTargets_[i]->Release();
            renderTargets_[i] = nullptr;
        }
    }

    HRESULT hr = swapChain_->ResizeBuffers(
        FRAME_COUNT,
        width,
        height,
        DXGI_FORMAT_R8G8B8A8_UNORM,
        0
    );

    if (FAILED(hr)) {
        PrintHRESULT(L"ResizeBuffers", hr);
        return false;
    }

    width_ = width;
    height_ = height;

    frameIndex_ = swapChain_->GetCurrentBackBufferIndex();

    return CreateRenderTargets();
}

bool D3D12Backend::CreateVertexBuffer() {
    constexpr UINT vertexBufferSize =
        static_cast<UINT>(sizeof(TRIANGLE_VERTICES));

    D3D12_HEAP_PROPERTIES heapProperties{};
    heapProperties.Type = D3D12_HEAP_TYPE_UPLOAD;
    heapProperties.CPUPageProperty = D3D12_CPU_PAGE_PROPERTY_UNKNOWN;
    heapProperties.MemoryPoolPreference =
        D3D12_MEMORY_POOL_UNKNOWN;
    heapProperties.CreationNodeMask = 1;
    heapProperties.VisibleNodeMask = 1;

    D3D12_RESOURCE_DESC bufferDesc{};
    bufferDesc.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER;
    bufferDesc.Alignment = 0;
    bufferDesc.Width = vertexBufferSize;
    bufferDesc.Height = 1;
    bufferDesc.DepthOrArraySize = 1;
    bufferDesc.MipLevels = 1;
    bufferDesc.Format = DXGI_FORMAT_UNKNOWN;
    bufferDesc.SampleDesc.Count = 1;
    bufferDesc.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;
    bufferDesc.Flags = D3D12_RESOURCE_FLAG_NONE;

    HRESULT hr = device_->CreateCommittedResource(
        &heapProperties,
        D3D12_HEAP_FLAG_NONE,
        &bufferDesc,
        D3D12_RESOURCE_STATE_GENERIC_READ,
        nullptr,
        __uuidof(ID3D12Resource),
        reinterpret_cast<void**>(&vertexBuffer_)
    );

    if (FAILED(hr)) {
        PrintHRESULT(L"Create vertex buffer", hr);
        return false;
    }

    void* mappedData = nullptr;

    D3D12_RANGE readRange{};
    readRange.Begin = 0;
    readRange.End = 0;

    hr = vertexBuffer_->Map(
        0,
        &readRange,
        &mappedData
    );

    if (FAILED(hr)) {
        PrintHRESULT(L"Vertex buffer Map", hr);
        return false;
    }

    std::memcpy(
        mappedData,
        TRIANGLE_VERTICES,
        vertexBufferSize
    );

    vertexBuffer_->Unmap(0, nullptr);

    vertexBufferView_.BufferLocation =
        vertexBuffer_->GetGPUVirtualAddress();

    vertexBufferView_.SizeInBytes = vertexBufferSize;
    vertexBufferView_.StrideInBytes = sizeof(Vertex);

    return true;
}

bool D3D12Backend::CreatePipeline() {
    static constexpr char shaderSource[] = R"(
struct VSInput
{
    float2 position : POSITION;
    float4 color    : COLOR;
};

struct VSOutput
{
    float4 position : SV_POSITION;
    float4 color    : COLOR;
};

VSOutput VSMain(VSInput input)
{
    VSOutput output;
    output.position = float4(input.position, 0.0f, 1.0f);
    output.color = input.color;
    return output;
}

float4 PSMain(VSOutput input) : SV_TARGET
{
    return input.color;
}
)";

    ID3DBlob* vertexShader = nullptr;
    ID3DBlob* pixelShader = nullptr;
    ID3DBlob* errorBlob = nullptr;

    HRESULT hr = D3DCompile(
        shaderSource,
        sizeof(shaderSource) - 1,
        "XSE_Triangle",
        nullptr,
        nullptr,
        "VSMain",
        "vs_5_0",
        D3DCOMPILE_ENABLE_STRICTNESS,
        0,
        &vertexShader,
        &errorBlob
    );

    if (FAILED(hr)) {
        PrintHRESULT(L"Vertex shader compilation", hr);

        if (errorBlob) {
            std::cerr
                << static_cast<const char*>(
                    errorBlob->GetBufferPointer()
                )
                << '\n';

            errorBlob->Release();
        }

        return false;
    }

    if (errorBlob) {
        errorBlob->Release();
        errorBlob = nullptr;
    }

    hr = D3DCompile(
        shaderSource,
        sizeof(shaderSource) - 1,
        "XSE_Triangle",
        nullptr,
        nullptr,
        "PSMain",
        "ps_5_0",
        D3DCOMPILE_ENABLE_STRICTNESS,
        0,
        &pixelShader,
        &errorBlob
    );

    if (FAILED(hr)) {
        PrintHRESULT(L"Pixel shader compilation", hr);

        if (errorBlob) {
            std::cerr
                << static_cast<const char*>(
                    errorBlob->GetBufferPointer()
                )
                << '\n';

            errorBlob->Release();
        }

        vertexShader->Release();
        return false;
    }

    if (errorBlob) {
        errorBlob->Release();
        errorBlob = nullptr;
    }

    // Root signature.

    D3D12_ROOT_SIGNATURE_DESC rootDesc{};
    rootDesc.NumParameters = 0;
    rootDesc.pParameters = nullptr;
    rootDesc.NumStaticSamplers = 0;
    rootDesc.pStaticSamplers = nullptr;
    rootDesc.Flags =
        D3D12_ROOT_SIGNATURE_FLAG_ALLOW_INPUT_ASSEMBLER_INPUT_LAYOUT;

    ID3DBlob* signatureBlob = nullptr;

    hr = D3D12SerializeRootSignature(
        &rootDesc,
        D3D_ROOT_SIGNATURE_VERSION_1,
        &signatureBlob,
        &errorBlob
    );

    if (FAILED(hr)) {
        PrintHRESULT(L"Root signature serialization", hr);

        if (errorBlob) {
            std::cerr
                << static_cast<const char*>(
                    errorBlob->GetBufferPointer()
                )
                << '\n';

            errorBlob->Release();
        }

        vertexShader->Release();
        pixelShader->Release();
        return false;
    }

    if (errorBlob) {
        errorBlob->Release();
        errorBlob = nullptr;
    }

    hr = device_->CreateRootSignature(
        0,
        signatureBlob->GetBufferPointer(),
        signatureBlob->GetBufferSize(),
        __uuidof(ID3D12RootSignature),
        reinterpret_cast<void**>(&rootSignature_)
    );

    signatureBlob->Release();

    if (FAILED(hr)) {
        PrintHRESULT(L"CreateRootSignature", hr);

        vertexShader->Release();
        pixelShader->Release();
        return false;
    }

    // Input layout.

    const D3D12_INPUT_ELEMENT_DESC inputElements[] = {
        {
            "POSITION",
            0,
            DXGI_FORMAT_R32G32_FLOAT,
            0,
            static_cast<UINT>(offsetof(Vertex, x)),
            D3D12_INPUT_CLASSIFICATION_PER_VERTEX_DATA,
            0
        },
        {
            "COLOR",
            0,
            DXGI_FORMAT_R32G32B32A32_FLOAT,
            0,
            static_cast<UINT>(offsetof(Vertex, r)),
            D3D12_INPUT_CLASSIFICATION_PER_VERTEX_DATA,
            0
        }
    };

    // Graphics pipeline state.

    D3D12_GRAPHICS_PIPELINE_STATE_DESC psoDesc{};

    psoDesc.pRootSignature = rootSignature_;

    psoDesc.VS = {
        vertexShader->GetBufferPointer(),
        vertexShader->GetBufferSize()
    };

    psoDesc.PS = {
        pixelShader->GetBufferPointer(),
        pixelShader->GetBufferSize()
    };

    psoDesc.BlendState.AlphaToCoverageEnable = FALSE;
    psoDesc.BlendState.IndependentBlendEnable = FALSE;

    auto& blend = psoDesc.BlendState.RenderTarget[0];

    blend.BlendEnable = FALSE;
    blend.LogicOpEnable = FALSE;
    blend.SrcBlend = D3D12_BLEND_ONE;
    blend.DestBlend = D3D12_BLEND_ZERO;
    blend.BlendOp = D3D12_BLEND_OP_ADD;
    blend.SrcBlendAlpha = D3D12_BLEND_ONE;
    blend.DestBlendAlpha = D3D12_BLEND_ZERO;
    blend.BlendOpAlpha = D3D12_BLEND_OP_ADD;
    blend.LogicOp = D3D12_LOGIC_OP_NOOP;
    blend.RenderTargetWriteMask =
        D3D12_COLOR_WRITE_ENABLE_ALL;

    psoDesc.SampleMask = std::numeric_limits<UINT>::max();

    psoDesc.RasterizerState.FillMode =
        D3D12_FILL_MODE_SOLID;

    psoDesc.RasterizerState.CullMode =
        D3D12_CULL_MODE_NONE;

    psoDesc.RasterizerState.FrontCounterClockwise = FALSE;
    psoDesc.RasterizerState.DepthBias = D3D12_DEFAULT_DEPTH_BIAS;
    psoDesc.RasterizerState.DepthBiasClamp =
        D3D12_DEFAULT_DEPTH_BIAS_CLAMP;

    psoDesc.RasterizerState.SlopeScaledDepthBias =
        D3D12_DEFAULT_SLOPE_SCALED_DEPTH_BIAS;

    psoDesc.RasterizerState.DepthClipEnable = TRUE;
    psoDesc.RasterizerState.MultisampleEnable = FALSE;
    psoDesc.RasterizerState.AntialiasedLineEnable = FALSE;
    psoDesc.RasterizerState.ForcedSampleCount = 0;
    psoDesc.RasterizerState.ConservativeRaster =
        D3D12_CONSERVATIVE_RASTERIZATION_MODE_OFF;

    psoDesc.InputLayout = {
        inputElements,
        static_cast<UINT>(sizeof(inputElements) /
                          sizeof(inputElements[0]))
    };

    psoDesc.PrimitiveTopologyType =
        D3D12_PRIMITIVE_TOPOLOGY_TYPE_TRIANGLE;

    psoDesc.NumRenderTargets = 1;
    psoDesc.RTVFormats[0] =
        DXGI_FORMAT_R8G8B8A8_UNORM;

    psoDesc.SampleDesc.Count = 1;

    hr = device_->CreateGraphicsPipelineState(
        &psoDesc,
        __uuidof(ID3D12PipelineState),
        reinterpret_cast<void**>(&pipelineState_)
    );

    vertexShader->Release();
    pixelShader->Release();

    if (FAILED(hr)) {
        PrintHRESULT(L"CreateGraphicsPipelineState", hr);
        return false;
    }

    if (!CreateVertexBuffer()) {
        return false;
    }

    std::wcout << L"Root signature created.\n";
    std::wcout << L"Graphics pipeline created.\n";
    std::wcout << L"Triangle vertex buffer created.\n";

    return true;
}

bool D3D12Backend::Initialize(
    HWND window,
    std::wstring& adapterName
) {
    window_ = window;

    HRESULT hr = CreateDXGIFactory1(
        __uuidof(IDXGIFactory4),
        reinterpret_cast<void**>(&factory_)
    );

    if (FAILED(hr)) {
        PrintHRESULT(L"CreateDXGIFactory1", hr);
        return false;
    }

    // Find a compatible hardware adapter.

    for (UINT i = 0;; ++i) {
        IDXGIAdapter1* adapter = nullptr;

        hr = factory_->EnumAdapters1(i, &adapter);

        if (hr == DXGI_ERROR_NOT_FOUND) {
            break;
        }

        if (FAILED(hr)) {
            continue;
        }

        DXGI_ADAPTER_DESC1 desc{};

        hr = adapter->GetDesc1(&desc);

        if (FAILED(hr)) {
            adapter->Release();
            continue;
        }

        if (desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) {
            adapter->Release();
            continue;
        }

        ID3D12Device* candidate = nullptr;

        hr = D3D12CreateDevice(
            adapter,
            D3D_FEATURE_LEVEL_11_0,
            __uuidof(ID3D12Device),
            reinterpret_cast<void**>(&candidate)
        );

        if (SUCCEEDED(hr)) {
            device_ = candidate;
            adapterName = desc.Description;
            adapter->Release();
            break;
        }

        adapter->Release();
    }

    if (!device_) {
        std::wcerr << L"No compatible GPU found.\n";
        return false;
    }

    std::wcout << L"Direct3D 12 device created successfully.\n";

    // Command queue.

    D3D12_COMMAND_QUEUE_DESC queueDesc{};
    queueDesc.Type = D3D12_COMMAND_LIST_TYPE_DIRECT;

    hr = device_->CreateCommandQueue(
        &queueDesc,
        __uuidof(ID3D12CommandQueue),
        reinterpret_cast<void**>(&commandQueue_)
    );

    if (FAILED(hr)) {
        PrintHRESULT(L"CreateCommandQueue", hr);
        return false;
    }

    // Swap chain dimensions.

    RECT rect{};

    if (!GetClientRect(window_, &rect)) {
        std::wcerr << L"GetClientRect failed.\n";
        return false;
    }

    width_ = static_cast<UINT>(rect.right - rect.left);
    height_ = static_cast<UINT>(rect.bottom - rect.top);

    if (width_ == 0 || height_ == 0) {
        width_ = 1280;
        height_ = 720;
    }

    DXGI_SWAP_CHAIN_DESC1 swapDesc{};

    swapDesc.Width = width_;
    swapDesc.Height = height_;
    swapDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    swapDesc.SampleDesc.Count = 1;
    swapDesc.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    swapDesc.BufferCount = FRAME_COUNT;
    swapDesc.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;

    IDXGISwapChain1* swapChain1 = nullptr;

    hr = factory_->CreateSwapChainForHwnd(
        commandQueue_,
        window_,
        &swapDesc,
        nullptr,
        nullptr,
        &swapChain1
    );

    if (FAILED(hr)) {
        PrintHRESULT(L"CreateSwapChainForHwnd", hr);
        return false;
    }

    hr = swapChain1->QueryInterface(
        __uuidof(IDXGISwapChain3),
        reinterpret_cast<void**>(&swapChain_)
    );

    swapChain1->Release();

    if (FAILED(hr)) {
        PrintHRESULT(L"SwapChain QueryInterface", hr);
        return false;
    }

    hr = factory_->MakeWindowAssociation(
        window_,
        DXGI_MWA_NO_ALT_ENTER
    );

    if (FAILED(hr)) {
        PrintHRESULT(L"MakeWindowAssociation", hr);
        return false;
    }

    // RTV descriptor heap.

    D3D12_DESCRIPTOR_HEAP_DESC heapDesc{};

    heapDesc.NumDescriptors = FRAME_COUNT;
    heapDesc.Type = D3D12_DESCRIPTOR_HEAP_TYPE_RTV;

    hr = device_->CreateDescriptorHeap(
        &heapDesc,
        __uuidof(ID3D12DescriptorHeap),
        reinterpret_cast<void**>(&rtvHeap_)
    );

    if (FAILED(hr)) {
        PrintHRESULT(L"CreateDescriptorHeap", hr);
        return false;
    }

    rtvDescriptorSize_ =
        device_->GetDescriptorHandleIncrementSize(
            D3D12_DESCRIPTOR_HEAP_TYPE_RTV
        );

    if (!CreateRenderTargets()) {
        return false;
    }

    // Command allocators.

    for (UINT i = 0; i < FRAME_COUNT; ++i) {
        hr = device_->CreateCommandAllocator(
            D3D12_COMMAND_LIST_TYPE_DIRECT,
            __uuidof(ID3D12CommandAllocator),
            reinterpret_cast<void**>(&commandAllocators_[i])
        );

        if (FAILED(hr)) {
            PrintHRESULT(L"CreateCommandAllocator", hr);
            return false;
        }
    }

    // Command list.

    hr = device_->CreateCommandList(
        0,
        D3D12_COMMAND_LIST_TYPE_DIRECT,
        commandAllocators_[0],
        nullptr,
        __uuidof(ID3D12GraphicsCommandList),
        reinterpret_cast<void**>(&commandList_)
    );

    if (FAILED(hr)) {
        PrintHRESULT(L"CreateCommandList", hr);
        return false;
    }

    hr = commandList_->Close();

    if (FAILED(hr)) {
        PrintHRESULT(L"Initial command list Close", hr);
        return false;
    }

    // Fence.

    hr = device_->CreateFence(
        0,
        D3D12_FENCE_FLAG_NONE,
        __uuidof(ID3D12Fence),
        reinterpret_cast<void**>(&fence_)
    );

    if (FAILED(hr)) {
        PrintHRESULT(L"CreateFence", hr);
        return false;
    }

    fenceEvent_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);

    if (!fenceEvent_) {
        std::wcerr << L"CreateEventW failed.\n";
        return false;
    }

    // Create the actual graphics pipeline.

    if (!CreatePipeline()) {
        std::wcerr << L"Graphics pipeline initialization failed.\n";
        return false;
    }

    frameIndex_ = swapChain_->GetCurrentBackBufferIndex();

    std::wcout << L"Swap chain initialized.\n";
    std::wcout << L"Render targets created.\n";
    std::wcout << L"Graphics pipeline initialized.\n";

    return true;
}

bool D3D12Backend::Render() {
    RECT rect{};

    if (!GetClientRect(window_, &rect)) {
        return false;
    }

    const UINT newWidth =
        static_cast<UINT>(rect.right - rect.left);

    const UINT newHeight =
        static_cast<UINT>(rect.bottom - rect.top);

    if (newWidth == 0 || newHeight == 0) {
        return true;
    }

    if (newWidth != width_ || newHeight != height_) {
        if (!ResizeSwapChain(newWidth, newHeight)) {
            return false;
        }
    }

    // Wait until this frame's allocator is available.

    if (frameFenceValues_[frameIndex_] != 0 &&
        fence_->GetCompletedValue() <
        frameFenceValues_[frameIndex_]) {

        HRESULT hr = fence_->SetEventOnCompletion(
            frameFenceValues_[frameIndex_],
            fenceEvent_
        );

        if (FAILED(hr)) {
            PrintHRESULT(L"Frame fence wait", hr);
            return false;
        }

        const DWORD waitResult =
            WaitForSingleObject(fenceEvent_, INFINITE);

        if (waitResult != WAIT_OBJECT_0) {
            std::wcerr << L"Frame fence wait failed.\n";
            return false;
        }
    }

    HRESULT hr = commandAllocators_[frameIndex_]->Reset();

    if (FAILED(hr)) {
        PrintHRESULT(L"Command allocator Reset", hr);
        return false;
    }

    hr = commandList_->Reset(
        commandAllocators_[frameIndex_],
        pipelineState_
    );

    if (FAILED(hr)) {
        PrintHRESULT(L"Command list Reset", hr);
        return false;
    }

    // PRESENT -> RENDER_TARGET.

    D3D12_RESOURCE_BARRIER barrier{};

    barrier.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    barrier.Transition.pResource =
        renderTargets_[frameIndex_];

    barrier.Transition.Subresource =
        D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;

    barrier.Transition.StateBefore =
        D3D12_RESOURCE_STATE_PRESENT;

    barrier.Transition.StateAfter =
        D3D12_RESOURCE_STATE_RENDER_TARGET;

    commandList_->ResourceBarrier(1, &barrier);

    D3D12_CPU_DESCRIPTOR_HANDLE rtv =
        rtvHeap_->GetCPUDescriptorHandleForHeapStart();

    rtv.ptr +=
        static_cast<SIZE_T>(frameIndex_) *
        rtvDescriptorSize_;

    commandList_->OMSetRenderTargets(
        1,
        &rtv,
        FALSE,
        nullptr
    );

    // Clear the background.

    const float clearColor[] = {
        0.025f,
        0.035f,
        0.055f,
        1.0f
    };

    commandList_->ClearRenderTargetView(
        rtv,
        clearColor,
        0,
        nullptr
    );

    // Set viewport and scissor rectangle.

    D3D12_VIEWPORT viewport{};

    viewport.TopLeftX = 0.0f;
    viewport.TopLeftY = 0.0f;
    viewport.Width = static_cast<float>(width_);
    viewport.Height = static_cast<float>(height_);
    viewport.MinDepth = 0.0f;
    viewport.MaxDepth = 1.0f;

    D3D12_RECT scissorRect{};

    scissorRect.left = 0;
    scissorRect.top = 0;
    scissorRect.right = static_cast<LONG>(width_);
    scissorRect.bottom = static_cast<LONG>(height_);

    commandList_->RSSetViewports(1, &viewport);
    commandList_->RSSetScissorRects(1, &scissorRect);

    // Bind graphics pipeline.

    commandList_->SetGraphicsRootSignature(rootSignature_);
    commandList_->SetPipelineState(pipelineState_);

    commandList_->IASetPrimitiveTopology(
        D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST
    );

    commandList_->IASetVertexBuffers(
        0,
        1,
        &vertexBufferView_
    );

    // Draw the triangle.

    commandList_->DrawInstanced(
        3,
        1,
        0,
        0
    );

    // RENDER_TARGET -> PRESENT.

    barrier.Transition.StateBefore =
        D3D12_RESOURCE_STATE_RENDER_TARGET;

    barrier.Transition.StateAfter =
        D3D12_RESOURCE_STATE_PRESENT;

    commandList_->ResourceBarrier(1, &barrier);

    hr = commandList_->Close();

    if (FAILED(hr)) {
        PrintHRESULT(L"Command list Close", hr);
        return false;
    }

    ID3D12CommandList* lists[] = {
        commandList_
    };

    commandQueue_->ExecuteCommandLists(
        1,
        lists
    );

    hr = swapChain_->Present(1, 0);

    if (FAILED(hr)) {
        PrintHRESULT(L"Present", hr);
        return false;
    }

    // Signal completion of this frame.

    const UINT64 signalValue = ++fenceValue_;

    hr = commandQueue_->Signal(
        fence_,
        signalValue
    );

    if (FAILED(hr)) {
        PrintHRESULT(L"Frame Signal", hr);
        return false;
    }

    frameFenceValues_[frameIndex_] = signalValue;

    frameIndex_ = swapChain_->GetCurrentBackBufferIndex();

    return true;
}

}
