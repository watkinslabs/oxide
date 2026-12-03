/* Windows Vulkan present probe (docs/31gb§4): a 64-bit Win32 program that
 * creates a window, a VK_KHR_win32_surface on it and a swapchain, and clears
 * each acquired image to a colour that cycles with the frame number. Every
 * stage prints one line, so a run says how far the present path reached.
 * Lines go to C:\vkclear.log. Exit 0 only when every frame was acquired
 * and presented. */
#define WIN32_LEAN_AND_MEAN
#define VK_USE_PLATFORM_WIN32_KHR
#define VK_NO_PROTOTYPES
#include <windows.h>
#include <vulkan/vulkan.h>
#include <stdio.h>
#include <stdlib.h>

#define FRAMES 900
#define WIDTH 640
#define HEIGHT 480

static PFN_vkGetInstanceProcAddr get_instance_proc;
static VkInstance instance;
static VkDevice device;
#define INSTANCE_FN(name) PFN_##name name = (PFN_##name)get_instance_proc( instance, #name )
#define DEVICE_FN(name) PFN_##name name = (PFN_##name)vkGetDeviceProcAddr( device, #name )

static void say( const char *stage, VkResult result )
{
    printf( "[VKCLEAR] %s result=%d\n", stage, (int)result );
    fflush( stdout );
}

static int fail( const char *stage, VkResult result )
{
    say( stage, result );
    printf( "[VKCLEAR] FAIL at %s\n", stage );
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

int main(void)
{
    HINSTANCE module = GetModuleHandleW( NULL );
    WNDCLASSW cls = { .lpfnWndProc = window_proc, .hInstance = module, .lpszClassName = L"OxideVkClear",
                      .hCursor = LoadCursorW( NULL, (LPCWSTR)IDC_ARROW ) };
    RECT rect = { 0, 0, WIDTH, HEIGHT };
    HMODULE loader;
    HWND hwnd;
    VkResult res;

    if (!freopen( "C:\\vkclear.log", "w", stdout )) return 1;

    if (!(loader = LoadLibraryA( "vulkan-1.dll" ))) { printf( "[VKCLEAR] FAIL vulkan-1.dll error=%lu\n", GetLastError() ); return 1; }
    get_instance_proc = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress( loader, "vkGetInstanceProcAddr" );
    if (!get_instance_proc) { printf( "[VKCLEAR] FAIL vkGetInstanceProcAddr absent\n" ); return 1; }

    RegisterClassW( &cls );
    AdjustWindowRect( &rect, WS_OVERLAPPEDWINDOW, FALSE );
    hwnd = CreateWindowW( L"OxideVkClear", L"Oxide Vulkan clear", WS_OVERLAPPEDWINDOW, 80, 80,
                          rect.right - rect.left, rect.bottom - rect.top, NULL, NULL, module, NULL );
    if (!hwnd) { printf( "[VKCLEAR] FAIL CreateWindow error=%lu\n", GetLastError() ); return 1; }
    ShowWindow( hwnd, SW_SHOW );
    UpdateWindow( hwnd );
    printf( "[VKCLEAR] window hwnd=%p\n", (void *)hwnd );

    {
        PFN_vkCreateInstance vkCreateInstance = (PFN_vkCreateInstance)get_instance_proc( NULL, "vkCreateInstance" );
        const char *extensions[] = { VK_KHR_SURFACE_EXTENSION_NAME, VK_KHR_WIN32_SURFACE_EXTENSION_NAME };
        VkApplicationInfo app = { .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO, .pApplicationName = "vkclear", .apiVersion = VK_API_VERSION_1_1 };
        VkInstanceCreateInfo info = { .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo = &app,
                                      .enabledExtensionCount = 2, .ppEnabledExtensionNames = extensions };
        if ((res = vkCreateInstance( &info, NULL, &instance ))) return fail( "vkCreateInstance", res );
        say( "vkCreateInstance", res );
    }

    INSTANCE_FN( vkCreateWin32SurfaceKHR );
    INSTANCE_FN( vkEnumeratePhysicalDevices );
    INSTANCE_FN( vkGetPhysicalDeviceProperties );
    INSTANCE_FN( vkGetPhysicalDeviceQueueFamilyProperties );
    INSTANCE_FN( vkGetPhysicalDeviceSurfaceSupportKHR );
    INSTANCE_FN( vkGetPhysicalDeviceSurfaceCapabilitiesKHR );
    INSTANCE_FN( vkGetPhysicalDeviceSurfaceFormatsKHR );
    INSTANCE_FN( vkCreateDevice );
    INSTANCE_FN( vkGetDeviceProcAddr );

    VkSurfaceKHR surface;
    {
        VkWin32SurfaceCreateInfoKHR info = { .sType = VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, .hinstance = module, .hwnd = hwnd };
        if ((res = vkCreateWin32SurfaceKHR( instance, &info, NULL, &surface ))) return fail( "vkCreateWin32SurfaceKHR", res );
        say( "vkCreateWin32SurfaceKHR", res );
    }

    VkPhysicalDevice physical[8];
    uint32_t count = 8, family = UINT32_MAX, chosen = 0;
    if ((res = vkEnumeratePhysicalDevices( instance, &count, physical )) < 0 || !count) return fail( "vkEnumeratePhysicalDevices", res );
    for (uint32_t i = 0; i < count && family == UINT32_MAX; i++)
    {
        VkQueueFamilyProperties families[16];
        uint32_t n = 16;
        vkGetPhysicalDeviceQueueFamilyProperties( physical[i], &n, families );
        for (uint32_t f = 0; f < n; f++)
        {
            VkBool32 present = VK_FALSE;
            vkGetPhysicalDeviceSurfaceSupportKHR( physical[i], f, surface, &present );
            if ((families[f].queueFlags & VK_QUEUE_GRAPHICS_BIT) && present) { family = f; chosen = i; break; }
        }
    }
    if (family == UINT32_MAX) return fail( "present-capable queue family", VK_ERROR_INCOMPATIBLE_DRIVER );
    {
        VkPhysicalDeviceProperties props;
        vkGetPhysicalDeviceProperties( physical[chosen], &props );
        printf( "[VKCLEAR] device=\"%s\" family=%u\n", props.deviceName, family );
    }

    {
        float priority = 1.0f;
        const char *extensions[] = { VK_KHR_SWAPCHAIN_EXTENSION_NAME };
        VkDeviceQueueCreateInfo queue = { .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, .queueFamilyIndex = family,
                                          .queueCount = 1, .pQueuePriorities = &priority };
        VkDeviceCreateInfo info = { .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, .queueCreateInfoCount = 1, .pQueueCreateInfos = &queue,
                                    .enabledExtensionCount = 1, .ppEnabledExtensionNames = extensions };
        if ((res = vkCreateDevice( physical[chosen], &info, NULL, &device ))) return fail( "vkCreateDevice", res );
        say( "vkCreateDevice", res );
    }

    DEVICE_FN( vkGetDeviceQueue );
    DEVICE_FN( vkCreateSwapchainKHR );
    DEVICE_FN( vkGetSwapchainImagesKHR );
    DEVICE_FN( vkAcquireNextImageKHR );
    DEVICE_FN( vkQueuePresentKHR );
    DEVICE_FN( vkQueueSubmit );
    DEVICE_FN( vkCreateCommandPool );
    DEVICE_FN( vkAllocateCommandBuffers );
    DEVICE_FN( vkBeginCommandBuffer );
    DEVICE_FN( vkEndCommandBuffer );
    DEVICE_FN( vkCmdPipelineBarrier );
    DEVICE_FN( vkCmdClearColorImage );
    DEVICE_FN( vkCreateSemaphore );
    DEVICE_FN( vkCreateFence );
    DEVICE_FN( vkWaitForFences );
    DEVICE_FN( vkResetFences );
    DEVICE_FN( vkResetCommandBuffer );
    DEVICE_FN( vkDeviceWaitIdle );

    VkQueue queue;
    vkGetDeviceQueue( device, family, 0, &queue );

    VkSurfaceCapabilitiesKHR caps;
    if ((res = vkGetPhysicalDeviceSurfaceCapabilitiesKHR( physical[chosen], surface, &caps ))) return fail( "surface capabilities", res );
    printf( "[VKCLEAR] surface extent=%ux%u images=%u..%u\n", caps.currentExtent.width, caps.currentExtent.height,
            caps.minImageCount, caps.maxImageCount );
    VkSurfaceFormatKHR formats[32];
    uint32_t nformats = 32;
    if ((res = vkGetPhysicalDeviceSurfaceFormatsKHR( physical[chosen], surface, &nformats, formats )) < 0 || !nformats) return fail( "surface formats", res );

    VkSwapchainKHR swapchain;
    {
        VkSwapchainCreateInfoKHR info = { .sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR, .surface = surface,
            .minImageCount = caps.minImageCount < 2 ? 2 : caps.minImageCount, .imageFormat = formats[0].format,
            .imageColorSpace = formats[0].colorSpace, .imageExtent = caps.currentExtent, .imageArrayLayers = 1,
            .imageUsage = VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT,
            .imageSharingMode = VK_SHARING_MODE_EXCLUSIVE, .preTransform = caps.currentTransform,
            .compositeAlpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR, .presentMode = VK_PRESENT_MODE_FIFO_KHR, .clipped = VK_TRUE };
        if ((res = vkCreateSwapchainKHR( device, &info, NULL, &swapchain ))) return fail( "vkCreateSwapchainKHR", res );
        say( "vkCreateSwapchainKHR", res );
    }
    VkImage images[16];
    uint32_t nimages = 16;
    if ((res = vkGetSwapchainImagesKHR( device, swapchain, &nimages, images )) < 0) return fail( "swapchain images", res );

    VkCommandPool pool;
    VkCommandBuffer cmd;
    VkSemaphore acquired, rendered;
    VkFence done;
    {
        VkCommandPoolCreateInfo pool_info = { .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
            .flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT, .queueFamilyIndex = family };
        VkCommandBufferAllocateInfo alloc = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, .commandBufferCount = 1,
            .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY };
        VkSemaphoreCreateInfo sem = { .sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO };
        VkFenceCreateInfo fence = { .sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, .flags = VK_FENCE_CREATE_SIGNALED_BIT };
        if ((res = vkCreateCommandPool( device, &pool_info, NULL, &pool ))) return fail( "command pool", res );
        alloc.commandPool = pool;
        if ((res = vkAllocateCommandBuffers( device, &alloc, &cmd ))) return fail( "command buffer", res );
        if (vkCreateSemaphore( device, &sem, NULL, &acquired ) || vkCreateSemaphore( device, &sem, NULL, &rendered ) ||
            vkCreateFence( device, &fence, NULL, &done )) return fail( "sync objects", VK_ERROR_OUT_OF_HOST_MEMORY );
    }

    uint32_t presented = 0;
    for (uint32_t frame = 0; frame < FRAMES && pump(); frame++)
    {
        uint32_t index;
        vkWaitForFences( device, 1, &done, VK_TRUE, UINT64_MAX );
        res = vkAcquireNextImageKHR( device, swapchain, UINT64_MAX, acquired, VK_NULL_HANDLE, &index );
        if (res < 0) return fail( "vkAcquireNextImageKHR", res );
        vkResetFences( device, 1, &done );

        float phase = (float)(frame % 180) / 180.0f;
        VkClearColorValue colour = { .float32 = { phase, 0.35f, 1.0f - phase, 1.0f } };
        VkImageSubresourceRange range = { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 };
        VkImageMemoryBarrier to_dst = { .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, .dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
            .oldLayout = VK_IMAGE_LAYOUT_UNDEFINED, .newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
            .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .image = images[index], .subresourceRange = range };
        VkImageMemoryBarrier to_present = to_dst;
        to_present.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
        to_present.dstAccessMask = 0;
        to_present.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
        to_present.newLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;
        VkCommandBufferBeginInfo begin = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT };

        vkResetCommandBuffer( cmd, 0 );
        vkBeginCommandBuffer( cmd, &begin );
        vkCmdPipelineBarrier( cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 1, &to_dst );
        vkCmdClearColorImage( cmd, images[index], VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &colour, 1, &range );
        vkCmdPipelineBarrier( cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, 0, 0, NULL, 0, NULL, 1, &to_present );
        vkEndCommandBuffer( cmd );

        VkPipelineStageFlags wait_stage = VK_PIPELINE_STAGE_TRANSFER_BIT;
        VkSubmitInfo submit = { .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .waitSemaphoreCount = 1, .pWaitSemaphores = &acquired,
            .pWaitDstStageMask = &wait_stage, .commandBufferCount = 1, .pCommandBuffers = &cmd,
            .signalSemaphoreCount = 1, .pSignalSemaphores = &rendered };
        if ((res = vkQueueSubmit( queue, 1, &submit, done ))) return fail( "vkQueueSubmit", res );
        VkPresentInfoKHR present = { .sType = VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, .waitSemaphoreCount = 1, .pWaitSemaphores = &rendered,
            .swapchainCount = 1, .pSwapchains = &swapchain, .pImageIndices = &index };
        res = vkQueuePresentKHR( queue, &present );
        if (res < 0) return fail( "vkQueuePresentKHR", res );
        presented++;
        if (frame == 0 || (frame + 1) % 120 == 0) { printf( "[VKCLEAR] presented=%u last=%d\n", presented, (int)res ); fflush( stdout ); }
    }
    vkDeviceWaitIdle( device );
    printf( "[VKCLEAR] %s presented=%u\n", presented == FRAMES ? "PASS" : "STOPPED", presented );
    fflush( stdout );
    return presented == FRAMES ? 0 : 1;
}
