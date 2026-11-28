
#pragma once

#include <windows.h>
#include <d3d12.h>
#include <dxgi1_6.h>
#include <string>

namespace xse::gpu {

class D3D12Backend {
public:
    D3D12Backend() = default;
    ~D3D12Backend();

    D3D12Backend(const D3D12Backend&) = delete;
    D3D12Backend& operator=(const D3D12Backend&) = delete;

    bool Initialize(HWND window, std::wstring& adapterName);
    bool Render();

private:
    static constexpr UINT FRAME_COUNT = 2;

    bool CreateRenderTargets();
    bool ResizeSwapChain(UINT width, UINT height);
    bool CreatePipeline();
    bool CreateVertexBuffer();
    bool WaitForGpu();

    IDXGIFactory4* factory_ = nullptr;
    ID3D12Device* device_ = nullptr;
    ID3D12CommandQueue* commandQueue_ = nullptr;
    IDXGISwapChain3* swapChain_ = nullptr;

    ID3D12DescriptorHeap* rtvHeap_ = nullptr;
    ID3D12Resource* renderTargets_[FRAME_COUNT]{};

    ID3D12CommandAllocator* commandAllocators_[FRAME_COUNT]{};
    ID3D12GraphicsCommandList* commandList_ = nullptr;

    ID3D12RootSignature* rootSignature_ = nullptr;
    ID3D12PipelineState* pipelineState_ = nullptr;

    ID3D12Resource* vertexBuffer_ = nullptr;
    D3D12_VERTEX_BUFFER_VIEW vertexBufferView_{};

    ID3D12Fence* fence_ = nullptr;
    HANDLE fenceEvent_ = nullptr;

    UINT64 fenceValue_ = 0;
    UINT64 frameFenceValues_[FRAME_COUNT]{};

    UINT frameIndex_ = 0;
    UINT width_ = 0;
    UINT height_ = 0;
    UINT rtvDescriptorSize_ = 0;

    HWND window_ = nullptr;
};

}
