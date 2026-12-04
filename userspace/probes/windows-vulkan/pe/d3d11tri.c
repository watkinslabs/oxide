/* Direct3D 11 present probe (docs/31gb§4): a 64-bit Win32 program that
 * creates a window, a hardware D3D11 device with a flip-model swapchain on
 * it, compiles a vertex and pixel shader at run time, and each frame clears
 * the back buffer to a colour that cycles with the frame number and draws
 * one triangle. Every stage prints one line to C:\d3d11tri.log, so a run
 * says how far the D3D11 path reached. The last frame is also copied back
 * and its pixels at the triangle's centre and in a corner are logged, so the
 * rendered picture is checked independently of the desktop that shows it.
 * Exit 0 only when every frame was presented and both pixels match. */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d3dcompiler.h>
#include <stdio.h>
#include <stdlib.h>

#define FRAMES 900
#define WIDTH 640
#define HEIGHT 480

typedef HRESULT (WINAPI *compile_fn)( const void *, SIZE_T, const char *, const D3D_SHADER_MACRO *, ID3DInclude *,
                                      const char *, const char *, UINT, UINT, ID3DBlob **, ID3DBlob ** );

static const char shader[] =
    "struct v { float4 pos : SV_Position; float4 col : COLOR; };\n"
    "v vs( float2 pos : POSITION, float3 col : COLOR ) { v o; o.pos = float4( pos, 0, 1 ); o.col = float4( col, 1 ); return o; }\n"
    "float4 ps( v i ) : SV_Target { return i.col; }\n";

static int fail( const char *stage, HRESULT hr )
{
    printf( "[D3D11TRI] FAIL at %s hr=%#lx\n", stage, (unsigned long)hr );
    fflush( stdout );
    return 1;
}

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

static HRESULT compile( compile_fn fn, const char *entry, const char *target, ID3DBlob **code )
{
    ID3DBlob *errors = NULL;
    HRESULT hr = fn( shader, sizeof(shader) - 1, "d3d11tri", NULL, NULL, entry, target, 0, 0, code, &errors );
    if (errors)
    {
        printf( "[D3D11TRI] %s: %.*s\n", entry, (int)ID3D10Blob_GetBufferSize( errors ), (const char *)ID3D10Blob_GetBufferPointer( errors ) );
        ID3D10Blob_Release( errors );
    }
    return hr;
}

/* Copy the back buffer to a staging texture and read the pixel at (x, y)
 * as 0xAABBGGRR (R8G8B8A8). */
static HRESULT read_pixel( ID3D11Device *device, ID3D11DeviceContext *context, ID3D11Texture2D *back, UINT x, UINT y, UINT *pixel )
{
    D3D11_TEXTURE2D_DESC desc;
    D3D11_MAPPED_SUBRESOURCE map;
    ID3D11Texture2D *staging;
    HRESULT hr;

    ID3D11Texture2D_GetDesc( back, &desc );
    desc.Usage = D3D11_USAGE_STAGING;
    desc.BindFlags = 0;
    desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    desc.MiscFlags = 0;
    if (FAILED(hr = ID3D11Device_CreateTexture2D( device, &desc, NULL, &staging ))) return hr;
    ID3D11DeviceContext_CopyResource( context, (ID3D11Resource *)staging, (ID3D11Resource *)back );
    if (SUCCEEDED(hr = ID3D11DeviceContext_Map( context, (ID3D11Resource *)staging, 0, D3D11_MAP_READ, 0, &map )))
    {
        *pixel = *(const UINT *)((const BYTE *)map.pData + y * map.RowPitch + x * 4);
        ID3D11DeviceContext_Unmap( context, (ID3D11Resource *)staging, 0 );
    }
    ID3D11Texture2D_Release( staging );
    return hr;
}

/* Every channel within `slack` of the expected 0xAABBGGRR value. */
static BOOL close_to( UINT got, UINT want, UINT slack )
{
    for (int shift = 0; shift < 32; shift += 8)
    {
        int a = (got >> shift) & 0xff, b = (want >> shift) & 0xff;
        if ((UINT)abs( a - b ) > slack) return FALSE;
    }
    return TRUE;
}

static void describe_adapter( ID3D11Device *device )
{
    IDXGIDevice *dxgi;
    IDXGIAdapter *adapter;
    DXGI_ADAPTER_DESC desc;
    char name[128];

    if (FAILED(ID3D11Device_QueryInterface( device, &IID_IDXGIDevice, (void **)&dxgi ))) return;
    if (SUCCEEDED(IDXGIDevice_GetAdapter( dxgi, &adapter )))
    {
        if (SUCCEEDED(IDXGIAdapter_GetDesc( adapter, &desc )))
        {
            WideCharToMultiByte( CP_UTF8, 0, desc.Description, -1, name, sizeof(name), NULL, NULL );
            printf( "[D3D11TRI] adapter=\"%s\" vendor=%04x device=%04x luid=%08lx:%08lx vram=%zuMiB\n", name, desc.VendorId, desc.DeviceId,
                    (unsigned long)desc.AdapterLuid.HighPart, (unsigned long)desc.AdapterLuid.LowPart, desc.DedicatedVideoMemory >> 20 );
        }
        IDXGIAdapter_Release( adapter );
    }
    IDXGIDevice_Release( dxgi );
}

int main(void)
{
    static const float vertices[] = { 0.0f, 0.6f, 1.0f, 0.2f, 0.2f,   0.55f, -0.5f, 0.2f, 1.0f, 0.2f,   -0.55f, -0.5f, 0.2f, 0.2f, 1.0f };
    static const D3D11_INPUT_ELEMENT_DESC layout_desc[] = {
        { "POSITION", 0, DXGI_FORMAT_R32G32_FLOAT, 0, 0, D3D11_INPUT_PER_VERTEX_DATA, 0 },
        { "COLOR", 0, DXGI_FORMAT_R32G32B32_FLOAT, 0, 8, D3D11_INPUT_PER_VERTEX_DATA, 0 },
    };
    HINSTANCE module = GetModuleHandleW( NULL );
    WNDCLASSW cls = { .lpfnWndProc = window_proc, .hInstance = module, .lpszClassName = L"OxideD3D11Tri",
                      .hCursor = LoadCursorW( NULL, (LPCWSTR)IDC_ARROW ) };
    RECT rect = { 0, 0, WIDTH, HEIGHT };
    DXGI_SWAP_CHAIN_DESC chain_desc = { 0 };
    D3D_FEATURE_LEVEL level, levels[] = { D3D_FEATURE_LEVEL_11_0 };
    ID3D11Device *device;
    ID3D11DeviceContext *context;
    IDXGISwapChain *chain;
    ID3D11Texture2D *back;
    ID3D11RenderTargetView *target;
    ID3DBlob *vs_code, *ps_code;
    ID3D11VertexShader *vs;
    ID3D11PixelShader *ps;
    ID3D11InputLayout *layout;
    ID3D11Buffer *buffer;
    HMODULE compiler;
    compile_fn compile_proc;
    HWND hwnd;
    HRESULT hr;

    if (!freopen( "C:\\d3d11tri.log", "w", stdout )) return 1;

    RegisterClassW( &cls );
    AdjustWindowRect( &rect, WS_OVERLAPPEDWINDOW, FALSE );
    hwnd = CreateWindowW( L"OxideD3D11Tri", L"Oxide Direct3D 11 triangle", WS_OVERLAPPEDWINDOW, 120, 120,
                          rect.right - rect.left, rect.bottom - rect.top, NULL, NULL, module, NULL );
    if (!hwnd) return fail( "CreateWindow", HRESULT_FROM_WIN32( GetLastError() ) );
    ShowWindow( hwnd, SW_SHOW );
    UpdateWindow( hwnd );
    printf( "[D3D11TRI] window hwnd=%p\n", (void *)hwnd );
    fflush( stdout );

    chain_desc.BufferDesc.Width = WIDTH;
    chain_desc.BufferDesc.Height = HEIGHT;
    chain_desc.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    chain_desc.SampleDesc.Count = 1;
    chain_desc.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    chain_desc.BufferCount = 2;
    chain_desc.OutputWindow = hwnd;
    chain_desc.Windowed = TRUE;
    chain_desc.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    hr = D3D11CreateDeviceAndSwapChain( NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, levels, 1, D3D11_SDK_VERSION,
                                        &chain_desc, &chain, &device, &level, &context );
    if (FAILED(hr)) return fail( "D3D11CreateDeviceAndSwapChain", hr );
    printf( "[D3D11TRI] device level=%#x\n", level );
    describe_adapter( device );
    fflush( stdout );

    if (FAILED(hr = IDXGISwapChain_GetBuffer( chain, 0, &IID_ID3D11Texture2D, (void **)&back ))) return fail( "GetBuffer", hr );
    if (FAILED(hr = ID3D11Device_CreateRenderTargetView( device, (ID3D11Resource *)back, NULL, &target ))) return fail( "CreateRenderTargetView", hr );
    ID3D11Texture2D_Release( back );

    if (!(compiler = LoadLibraryA( "d3dcompiler_47.dll" ))) return fail( "d3dcompiler_47.dll", HRESULT_FROM_WIN32( GetLastError() ) );
    if (!(compile_proc = (compile_fn)(void *)GetProcAddress( compiler, "D3DCompile" ))) return fail( "D3DCompile", E_NOINTERFACE );
    if (FAILED(hr = compile( compile_proc, "vs", "vs_4_0", &vs_code ))) return fail( "compile vs", hr );
    if (FAILED(hr = compile( compile_proc, "ps", "ps_4_0", &ps_code ))) return fail( "compile ps", hr );
    if (FAILED(hr = ID3D11Device_CreateVertexShader( device, ID3D10Blob_GetBufferPointer( vs_code ), ID3D10Blob_GetBufferSize( vs_code ), NULL, &vs ))) return fail( "CreateVertexShader", hr );
    if (FAILED(hr = ID3D11Device_CreatePixelShader( device, ID3D10Blob_GetBufferPointer( ps_code ), ID3D10Blob_GetBufferSize( ps_code ), NULL, &ps ))) return fail( "CreatePixelShader", hr );
    if (FAILED(hr = ID3D11Device_CreateInputLayout( device, layout_desc, 2, ID3D10Blob_GetBufferPointer( vs_code ), ID3D10Blob_GetBufferSize( vs_code ), &layout ))) return fail( "CreateInputLayout", hr );
    {
        D3D11_BUFFER_DESC desc = { sizeof(vertices), D3D11_USAGE_IMMUTABLE, D3D11_BIND_VERTEX_BUFFER, 0, 0, 0 };
        D3D11_SUBRESOURCE_DATA data = { vertices, 0, 0 };
        if (FAILED(hr = ID3D11Device_CreateBuffer( device, &desc, &data, &buffer ))) return fail( "CreateBuffer", hr );
    }
    printf( "[D3D11TRI] pipeline ready\n" );
    fflush( stdout );

    {
        UINT stride = 5 * sizeof(float), offset = 0;
        D3D11_VIEWPORT viewport = { 0.0f, 0.0f, WIDTH, HEIGHT, 0.0f, 1.0f };
        ID3D11DeviceContext_IASetInputLayout( context, layout );
        ID3D11DeviceContext_IASetVertexBuffers( context, 0, 1, &buffer, &stride, &offset );
        ID3D11DeviceContext_IASetPrimitiveTopology( context, D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST );
        ID3D11DeviceContext_VSSetShader( context, vs, NULL, 0 );
        ID3D11DeviceContext_PSSetShader( context, ps, NULL, 0 );
        ID3D11DeviceContext_RSSetViewports( context, 1, &viewport );
    }

    UINT presented = 0, centre = 0, corner = 0;
    BOOL pixels = FALSE;
    for (UINT frame = 0; frame < FRAMES && pump(); frame++)
    {
        float phase = (float)(frame % 180) / 180.0f;
        const float colour[4] = { 0.1f + 0.3f * phase, 0.1f, 0.4f - 0.3f * phase, 1.0f };
        /* Flip model unbinds the back buffer at each present. */
        ID3D11DeviceContext_OMSetRenderTargets( context, 1, &target, NULL );
        ID3D11DeviceContext_ClearRenderTargetView( context, target, colour );
        ID3D11DeviceContext_Draw( context, 3, 0 );
        if (frame == FRAMES - 1)
        {
            /* The last frame's clear is phase (FRAMES-1)%180; the centroid
             * of the triangle blends its three vertex colours equally. */
            UINT want_corner = 0xff000000 | (UINT)(colour[2] * 255.0f + 0.5f) << 16 | (UINT)(colour[1] * 255.0f + 0.5f) << 8 | (UINT)(colour[0] * 255.0f + 0.5f);
            UINT want_centre = 0xff777777;
            if (FAILED(IDXGISwapChain_GetBuffer( chain, 0, &IID_ID3D11Texture2D, (void **)&back ))) return fail( "GetBuffer readback", E_FAIL );
            if (FAILED(hr = read_pixel( device, context, back, WIDTH / 2, (UINT)(HEIGHT * (1.0f - (0.6f - 0.5f - 0.5f) / 3.0f) / 2.0f), &centre ))) return fail( "readback centre", hr );
            if (FAILED(hr = read_pixel( device, context, back, 4, 4, &corner ))) return fail( "readback corner", hr );
            ID3D11Texture2D_Release( back );
            pixels = close_to( centre, want_centre, 8 ) && close_to( corner, want_corner, 8 );
            printf( "[D3D11TRI] readback centre=%08x want=%08x corner=%08x want=%08x %s\n", centre, want_centre, corner, want_corner, pixels ? "match" : "MISMATCH" );
            fflush( stdout );
        }
        hr = IDXGISwapChain_Present( chain, 1, 0 );
        if (FAILED(hr)) return fail( "Present", hr );
        presented++;
        if (frame == 0 || (frame + 1) % 120 == 0) { printf( "[D3D11TRI] presented=%u last=%#lx\n", presented, (unsigned long)hr ); fflush( stdout ); }
    }
    BOOL pass = presented == FRAMES && pixels;
    printf( "[D3D11TRI] %s presented=%u\n", pass ? "PASS" : "STOPPED", presented );
    fflush( stdout );
    return pass ? 0 : 1;
}
