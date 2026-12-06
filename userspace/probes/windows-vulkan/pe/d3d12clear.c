/* Direct3D 12 present test (docs/31e§4 system-folder layers): a 64-bit Win32 program that
 * enumerates the first DXGI adapter, creates a D3D12 device on it, a direct
 * command queue and a flip-model swapchain on a window, then for FRAMES
 * frames clears the back buffer to a colour that changes every PHASE frames
 * and presents it. The last frame is also copied to a readback buffer and
 * its centre pixel is compared with the clear colour, so the result is
 * checked independently of the desktop that shows it. Every stage prints one
 * line to stdout and to d3d12clear.log in the account's temporary folder;
 * exit 0 and a PASS line only when every frame was presented and the pixel
 * matches. */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <d3d12.h>
#include <dxgi1_4.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#define FRAMES 600
#define PHASE 60
#define BUFFERS 2
#define WIDTH 640
#define HEIGHT 480
#define TAG "[D3D12CLEAR]"

/* Red, green, blue, yellow: phase i clears to COLOURS[i % 4]. */
static const float COLOURS[4][4] = { { 1, 0, 0, 1 }, { 0, 1, 0, 1 }, { 0, 0, 1, 1 }, { 1, 1, 0, 1 } };

static FILE *log_file;

/* One line to stdout and the log, flushed so a crash keeps every earlier line. */
static void out( const char *format, ... )
{
    va_list args;
    va_start( args, format );
    vprintf( format, args );
    va_end( args );
    fflush( stdout );
    if (!log_file) return;
    va_start( args, format );
    vfprintf( log_file, format, args );
    va_end( args );
    fflush( log_file );
}

static int fail( const char *stage, HRESULT hr )
{
    out( TAG " FAIL at %s hr=%#lx\n", stage, (unsigned long)hr );
    return 1;
}

static void say( const char *stage ) { out( TAG " %s\n", stage ); }

static LRESULT CALLBACK window_proc( HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam )
{
    if (msg == WM_DESTROY) { PostQuitMessage( 0 ); return 0; }
    return DefWindowProcW( hwnd, msg, wparam, lparam );
}

static BOOL pump(void)
{
    MSG msg;
    while (PeekMessageW( &msg, NULL, 0, 0, PM_REMOVE ))
    {
        if (msg.message == WM_QUIT) return FALSE;
        TranslateMessage( &msg );
        DispatchMessageW( &msg );
    }
    return TRUE;
}

static void barrier( ID3D12GraphicsCommandList *list, ID3D12Resource *res, D3D12_RESOURCE_STATES from, D3D12_RESOURCE_STATES to )
{
    D3D12_RESOURCE_BARRIER b;
    memset( &b, 0, sizeof(b) );
    b.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    b.Transition.pResource = res;
    b.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
    b.Transition.StateBefore = from;
    b.Transition.StateAfter = to;
    ID3D12GraphicsCommandList_ResourceBarrier( list, 1, &b );
}

/* Signal `value` on the queue and wait until the GPU reaches it. */
static HRESULT drain( ID3D12CommandQueue *queue, ID3D12Fence *fence, HANDLE event, UINT64 value )
{
    HRESULT hr = ID3D12CommandQueue_Signal( queue, fence, value );
    if (FAILED(hr)) return hr;
    if (ID3D12Fence_GetCompletedValue( fence ) >= value) return S_OK;
    if (FAILED(hr = ID3D12Fence_SetEventOnCompletion( fence, value, event ))) return hr;
    return WaitForSingleObject( event, 10000 ) == WAIT_OBJECT_0 ? S_OK : HRESULT_FROM_WIN32( WAIT_TIMEOUT );
}

static BYTE unorm( float value ) { return (BYTE)(value * 255.0f + 0.5f); }

int main(void)
{
    ID3D12Resource *back[BUFFERS], *readback;
    D3D12_CPU_DESCRIPTOR_HANDLE rtv_start, rtv;
    D3D12_PLACED_SUBRESOURCE_FOOTPRINT footprint;
    D3D12_TEXTURE_COPY_LOCATION dst, src;
    D3D12_DESCRIPTOR_HEAP_DESC heap_desc;
    D3D12_COMMAND_QUEUE_DESC queue_desc;
    D3D12_HEAP_PROPERTIES heap_props;
    D3D12_RESOURCE_DESC buffer_desc, back_desc;
    DXGI_SWAP_CHAIN_DESC1 sc_desc;
    ID3D12GraphicsCommandList *list;
    ID3D12CommandAllocator *alloc;
    ID3D12DescriptorHeap *heap;
    ID3D12CommandQueue *queue;
    IDXGISwapChain1 *sc1;
    IDXGISwapChain3 *sc;
    IDXGIFactory4 *factory;
    IDXGIAdapter1 *adapter, *by_luid;
    DXGI_ADAPTER_DESC1 desc;
    ID3D12Device *device;
    ID3D12Fence *fence;
    UINT64 fence_value = 0, total = 0;
    UINT rtv_size, frame, index, pixel, expect;
    WNDCLASSW wc;
    HANDLE event;
    HWND hwnd;
    HRESULT hr;
    LUID luid;
    BYTE *map;
    RECT rect = { 0, 0, WIDTH, HEIGHT };
    char log_path[MAX_PATH];
    DWORD len = GetTempPathA( MAX_PATH - 16, log_path );

    if (len && len < MAX_PATH - 16) { strcpy( log_path + len, "d3d12clear.log" ); log_file = fopen( log_path, "w" ); }
    out( TAG " log %s %s\n", len ? log_path : "-", log_file ? "open" : "unavailable" );

    if (FAILED(hr = CreateDXGIFactory2( 0, &IID_IDXGIFactory4, (void **)&factory ))) return fail( "CreateDXGIFactory2", hr );
    if (FAILED(hr = IDXGIFactory4_EnumAdapters1( factory, 0, &adapter ))) return fail( "EnumAdapters1", hr );
    IDXGIAdapter1_GetDesc1( adapter, &desc );
    out( TAG " adapter \"%ls\" vendor=%04x device=%04x luid=%lx:%08lx vram=%llu MiB\n", desc.Description, desc.VendorId, desc.DeviceId,
            (long)desc.AdapterLuid.HighPart, desc.AdapterLuid.LowPart, (unsigned long long)(desc.DedicatedVideoMemory >> 20) );

    if (FAILED(hr = D3D12CreateDevice( (IUnknown *)adapter, D3D_FEATURE_LEVEL_11_0, &IID_ID3D12Device, (void **)&device ))) return fail( "D3D12CreateDevice", hr );
    device->lpVtbl->GetAdapterLuid( device, &luid );
    hr = IDXGIFactory4_EnumAdapterByLuid( factory, luid, &IID_IDXGIAdapter1, (void **)&by_luid );
    out( TAG " device luid=%lx:%08lx matches-adapter=%d enum-by-luid hr=%#lx\n", (long)luid.HighPart, luid.LowPart,
            !memcmp( &luid, &desc.AdapterLuid, sizeof(luid) ), (unsigned long)hr );
    if (SUCCEEDED(hr)) IDXGIAdapter1_Release( by_luid );

    memset( &queue_desc, 0, sizeof(queue_desc) );
    queue_desc.Type = D3D12_COMMAND_LIST_TYPE_DIRECT;
    if (FAILED(hr = ID3D12Device_CreateCommandQueue( device, &queue_desc, &IID_ID3D12CommandQueue, (void **)&queue ))) return fail( "CreateCommandQueue", hr );
    say( "device and queue created" );

    memset( &wc, 0, sizeof(wc) );
    wc.lpfnWndProc = window_proc;
    wc.hInstance = GetModuleHandleW( NULL );
    wc.hCursor = LoadCursorW( NULL, (LPCWSTR)IDC_ARROW );
    wc.lpszClassName = L"d3d12clear";
    RegisterClassW( &wc );
    AdjustWindowRect( &rect, WS_OVERLAPPEDWINDOW, FALSE );
    hwnd = CreateWindowW( L"d3d12clear", L"Oxide D3D12 Test", WS_OVERLAPPEDWINDOW | WS_VISIBLE, CW_USEDEFAULT, CW_USEDEFAULT,
                          rect.right - rect.left, rect.bottom - rect.top, NULL, NULL, wc.hInstance, NULL );
    if (!hwnd) return fail( "CreateWindow", HRESULT_FROM_WIN32( GetLastError() ) );

    memset( &sc_desc, 0, sizeof(sc_desc) );
    sc_desc.Width = WIDTH;
    sc_desc.Height = HEIGHT;
    sc_desc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sc_desc.SampleDesc.Count = 1;
    sc_desc.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sc_desc.BufferCount = BUFFERS;
    sc_desc.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    if (FAILED(hr = IDXGIFactory4_CreateSwapChainForHwnd( factory, (IUnknown *)queue, hwnd, &sc_desc, NULL, NULL, &sc1 ))) return fail( "CreateSwapChainForHwnd", hr );
    if (FAILED(hr = IDXGISwapChain1_QueryInterface( sc1, &IID_IDXGISwapChain3, (void **)&sc ))) return fail( "IDXGISwapChain3", hr );
    say( "swapchain created" );

    memset( &heap_desc, 0, sizeof(heap_desc) );
    heap_desc.Type = D3D12_DESCRIPTOR_HEAP_TYPE_RTV;
    heap_desc.NumDescriptors = BUFFERS;
    if (FAILED(hr = ID3D12Device_CreateDescriptorHeap( device, &heap_desc, &IID_ID3D12DescriptorHeap, (void **)&heap ))) return fail( "CreateDescriptorHeap", hr );
    heap->lpVtbl->GetCPUDescriptorHandleForHeapStart( heap, &rtv_start );
    rtv_size = ID3D12Device_GetDescriptorHandleIncrementSize( device, D3D12_DESCRIPTOR_HEAP_TYPE_RTV );
    for (index = 0; index < BUFFERS; ++index)
    {
        if (FAILED(hr = IDXGISwapChain3_GetBuffer( sc, index, &IID_ID3D12Resource, (void **)&back[index] ))) return fail( "GetBuffer", hr );
        rtv.ptr = rtv_start.ptr + (SIZE_T)index * rtv_size;
        ID3D12Device_CreateRenderTargetView( device, back[index], NULL, rtv );
    }

    /* Readback buffer large enough for one back buffer's footprint. */
    back[0]->lpVtbl->GetDesc( back[0], &back_desc );
    ID3D12Device_GetCopyableFootprints( device, &back_desc, 0, 1, 0, &footprint, NULL, NULL, &total );
    memset( &heap_props, 0, sizeof(heap_props) );
    heap_props.Type = D3D12_HEAP_TYPE_READBACK;
    memset( &buffer_desc, 0, sizeof(buffer_desc) );
    buffer_desc.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER;
    buffer_desc.Width = total;
    buffer_desc.Height = buffer_desc.DepthOrArraySize = buffer_desc.MipLevels = 1;
    buffer_desc.SampleDesc.Count = 1;
    buffer_desc.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;
    if (FAILED(hr = ID3D12Device_CreateCommittedResource( device, &heap_props, D3D12_HEAP_FLAG_NONE, &buffer_desc, D3D12_RESOURCE_STATE_COPY_DEST, NULL,
                                                          &IID_ID3D12Resource, (void **)&readback ))) return fail( "CreateCommittedResource(readback)", hr );

    if (FAILED(hr = ID3D12Device_CreateCommandAllocator( device, D3D12_COMMAND_LIST_TYPE_DIRECT, &IID_ID3D12CommandAllocator, (void **)&alloc ))) return fail( "CreateCommandAllocator", hr );
    if (FAILED(hr = ID3D12Device_CreateCommandList( device, 0, D3D12_COMMAND_LIST_TYPE_DIRECT, alloc, NULL, &IID_ID3D12GraphicsCommandList, (void **)&list ))) return fail( "CreateCommandList", hr );
    ID3D12GraphicsCommandList_Close( list );
    if (FAILED(hr = ID3D12Device_CreateFence( device, 0, D3D12_FENCE_FLAG_NONE, &IID_ID3D12Fence, (void **)&fence ))) return fail( "CreateFence", hr );
    event = CreateEventW( NULL, FALSE, FALSE, NULL );
    say( "render targets, readback buffer and fence created" );

    for (frame = 0; frame < FRAMES; ++frame)
    {
        const float *colour = COLOURS[(frame / PHASE) % 4];
        BOOL last = frame == FRAMES - 1;
        ID3D12CommandList *lists[1];

        if (!pump()) return fail( "window closed", E_ABORT );
        index = IDXGISwapChain3_GetCurrentBackBufferIndex( sc );
        if (FAILED(hr = ID3D12CommandAllocator_Reset( alloc ))) return fail( "CommandAllocator_Reset", hr );
        if (FAILED(hr = ID3D12GraphicsCommandList_Reset( list, alloc, NULL ))) return fail( "CommandList_Reset", hr );
        barrier( list, back[index], D3D12_RESOURCE_STATE_PRESENT, D3D12_RESOURCE_STATE_RENDER_TARGET );
        rtv.ptr = rtv_start.ptr + (SIZE_T)index * rtv_size;
        ID3D12GraphicsCommandList_ClearRenderTargetView( list, rtv, colour, 0, NULL );
        if (last)
        {
            barrier( list, back[index], D3D12_RESOURCE_STATE_RENDER_TARGET, D3D12_RESOURCE_STATE_COPY_SOURCE );
            memset( &dst, 0, sizeof(dst) );
            dst.pResource = readback;
            dst.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
            dst.PlacedFootprint = footprint;
            memset( &src, 0, sizeof(src) );
            src.pResource = back[index];
            src.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX;
            ID3D12GraphicsCommandList_CopyTextureRegion( list, &dst, 0, 0, 0, &src, NULL );
            barrier( list, back[index], D3D12_RESOURCE_STATE_COPY_SOURCE, D3D12_RESOURCE_STATE_PRESENT );
        }
        else barrier( list, back[index], D3D12_RESOURCE_STATE_RENDER_TARGET, D3D12_RESOURCE_STATE_PRESENT );
        if (FAILED(hr = ID3D12GraphicsCommandList_Close( list ))) return fail( "CommandList_Close", hr );
        lists[0] = (ID3D12CommandList *)list;
        ID3D12CommandQueue_ExecuteCommandLists( queue, 1, lists );
        if (FAILED(hr = IDXGISwapChain3_Present( sc, 1, 0 ))) return fail( "Present", hr );
        if (FAILED(hr = drain( queue, fence, event, ++fence_value ))) return fail( "fence wait", hr );
        if (frame % PHASE == 0) { out( TAG " frame %u presented\n", frame ); }
    }

    if (FAILED(hr = ID3D12Resource_Map( readback, 0, NULL, (void **)&map ))) return fail( "Map(readback)", hr );
    memcpy( &pixel, map + footprint.Footprint.RowPitch * (HEIGHT / 2) + 4 * (WIDTH / 2), sizeof(pixel) );
    ID3D12Resource_Unmap( readback, 0, NULL );
    {
        const float *colour = COLOURS[((FRAMES - 1) / PHASE) % 4];
        expect = unorm( colour[0] ) | unorm( colour[1] ) << 8 | unorm( colour[2] ) << 16 | (UINT)unorm( colour[3] ) << 24;
    }
    if (pixel != expect)
    {
        out( TAG " FAIL centre pixel %08x expected %08x\n", pixel, expect );
        return 1;
    }
    out( TAG " PASS frames=%u pixel=%08x adapter=\"%ls\"\n", FRAMES, pixel, desc.Description );
    DestroyWindow( hwnd );
    return 0;
}
