/* Windows WASAPI render probe: a 64-bit console program that opens the
 * default render endpoint in shared event-callback mode (the shape SDL3's
 * WASAPI backend uses), writes a 440 Hz sine for SECONDS seconds and logs
 * once per second: event signals and timeouts, frames released, the
 * stream position, and whether the samples it released still hold the sine
 * after ReleaseBuffer (a zero readback means the render path scaled or
 * cleared the client buffer in place). On a wait timeout it still tops the
 * buffer up, so the data path is measured even when the event path is
 * broken. Lines go to stdout and C:\wasapi-probe.log; exit 0 only when every
 * second saw an event and the readback held. */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <initguid.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <audiopolicy.h>
#include <math.h>
#include <stdio.h>

#define SECONDS 10
#define TONE_HZ 440.0
#define AMPLITUDE 0.5
#define WAIT_MS 200
#define REFTIMES_PER_SEC 10000000LL

/* KSDATAFORMAT_SUBTYPE_IEEE_FLOAT */
DEFINE_GUID( probe_subtype_float, 0x00000003, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 );

static FILE *log_file;
static LARGE_INTEGER qpc_freq;

/* Milliseconds from the performance counter: a system service, unlike the
 * tick count, which reads the shared user data page. */
static ULONGLONG now_ms( void )
{
    LARGE_INTEGER now;
    QueryPerformanceCounter( &now );
    return (ULONGLONG)(now.QuadPart * 1000 / qpc_freq.QuadPart);
}

static void say( const char *fmt, ... )
{
    char line[512];
    va_list args;
    va_start( args, fmt ); vsnprintf( line, sizeof(line), fmt, args ); va_end( args );
    printf( "[WASAPI] %s\n", line ); fflush( stdout );
    if (log_file) { fprintf( log_file, "[WASAPI] %s\n", line ); fflush( log_file ); }
}

static int fail( const char *stage, HRESULT hr )
{
    say( "FAIL at %s hr=0x%08lx", stage, (unsigned long)hr );
    return 1;
}

static int is_float( const WAVEFORMATEX *fmt )
{
    if (fmt->wFormatTag == WAVE_FORMAT_IEEE_FLOAT) return 1;
    if (fmt->wFormatTag != WAVE_FORMAT_EXTENSIBLE) return 0;
    return IsEqualGUID( &((const WAVEFORMATEXTENSIBLE *)fmt)->SubFormat, &probe_subtype_float );
}

/* Fill FRAMES frames at PHASE; returns the advanced phase. */
static double fill( BYTE *data, UINT32 frames, const WAVEFORMATEX *fmt, double phase )
{
    const double step = 2.0 * M_PI * TONE_HZ / fmt->nSamplesPerSec;
    UINT32 f, c;
    for (f = 0; f < frames; f++, phase += step)
    {
        double v = AMPLITUDE * sin( phase );
        for (c = 0; c < fmt->nChannels; c++)
        {
            if (is_float( fmt )) ((float *)data)[f * fmt->nChannels + c] = (float)v;
            else if (fmt->wBitsPerSample == 16) ((short *)data)[f * fmt->nChannels + c] = (short)(v * 32767);
            else if (fmt->wBitsPerSample == 32) ((int *)data)[f * fmt->nChannels + c] = (int)(v * 2147483647.0);
        }
    }
    return fmod( phase, 2.0 * M_PI );
}

/* Sum of absolute sample values over the released region. */
static double readback( const BYTE *data, UINT32 frames, const WAVEFORMATEX *fmt )
{
    UINT32 i, n = frames * fmt->nChannels;
    double sum = 0;
    for (i = 0; i < n; i++)
    {
        if (is_float( fmt )) sum += fabs( ((const float *)data)[i] );
        else if (fmt->wBitsPerSample == 16) sum += abs( ((const short *)data)[i] ) / 32767.0;
        else if (fmt->wBitsPerSample == 32) sum += fabs( ((const int *)data)[i] / 2147483647.0 );
    }
    return sum;
}

int main( void )
{
    IMMDeviceEnumerator *enumerator = NULL;
    IMMDevice *device = NULL;
    IAudioClient *client = NULL;
    IAudioRenderClient *render = NULL;
    ISimpleAudioVolume *simple = NULL;
    IAudioStreamVolume *stream_vol = NULL;
    IAudioClock *clock = NULL;
    WAVEFORMATEX *fmt = NULL;
    UINT32 bufsize = 0, padding, avail, i;
    UINT64 freq = 0, pos = 0;
    HANDLE event;
    HRESULT hr;
    LPWSTR id = NULL;
    double phase = 0;
    int sec, bad = 0;

    log_file = fopen( "C:\\wasapi-probe.log", "w" );
    QueryPerformanceFrequency( &qpc_freq );
    if ((hr = CoInitializeEx( NULL, COINIT_MULTITHREADED )) < 0) return fail( "CoInitializeEx", hr );
    if ((hr = CoCreateInstance( &CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator,
                                (void **)&enumerator )) < 0) return fail( "MMDeviceEnumerator", hr );
    if ((hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint( enumerator, eRender, eConsole, &device )) < 0)
        return fail( "GetDefaultAudioEndpoint", hr );
    if (IMMDevice_GetId( device, &id ) >= 0) say( "device %ls", id );
    if ((hr = IMMDevice_Activate( device, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&client )) < 0)
        return fail( "Activate", hr );
    if ((hr = IAudioClient_GetMixFormat( client, &fmt )) < 0) return fail( "GetMixFormat", hr );
    say( "mix tag=0x%x ch=%u rate=%lu bits=%u align=%u float=%d", fmt->wFormatTag, fmt->nChannels,
         (unsigned long)fmt->nSamplesPerSec, fmt->wBitsPerSample, fmt->nBlockAlign, is_float( fmt ) );
    if ((hr = IAudioClient_Initialize( client, AUDCLNT_SHAREMODE_SHARED,
                                       AUDCLNT_STREAMFLAGS_EVENTCALLBACK | AUDCLNT_STREAMFLAGS_NOPERSIST,
                                       0, 0, fmt, NULL )) < 0) return fail( "Initialize", hr );
    event = CreateEventW( NULL, FALSE, FALSE, NULL );
    if ((hr = IAudioClient_SetEventHandle( client, event )) < 0) return fail( "SetEventHandle", hr );
    if ((hr = IAudioClient_GetBufferSize( client, &bufsize )) < 0) return fail( "GetBufferSize", hr );
    if ((hr = IAudioClient_GetService( client, &IID_IAudioRenderClient, (void **)&render )) < 0)
        return fail( "GetService(render)", hr );
    if (IAudioClient_GetService( client, &IID_ISimpleAudioVolume, (void **)&simple ) >= 0)
    {
        float level = -1; BOOL mute = -1;
        ISimpleAudioVolume_GetMasterVolume( simple, &level );
        ISimpleAudioVolume_GetMute( simple, &mute );
        say( "session volume=%.3f mute=%d", level, mute );
    }
    if (IAudioClient_GetService( client, &IID_IAudioStreamVolume, (void **)&stream_vol ) >= 0)
    {
        UINT32 count = 0;
        IAudioStreamVolume_GetChannelCount( stream_vol, &count );
        for (i = 0; i < count; i++)
        {
            float level = -1;
            IAudioStreamVolume_GetChannelVolume( stream_vol, i, &level );
            say( "stream channel %u volume=%.3f", i, level );
        }
    }
    if (IAudioClient_GetService( client, &IID_IAudioClock, (void **)&clock ) >= 0) IAudioClock_GetFrequency( clock, &freq );
    say( "bufsize=%u frames clockfreq=%llu", bufsize, (unsigned long long)freq );

    /* Prefill the whole buffer, as SDL does before Start. */
    {
        BYTE *data;
        if ((hr = IAudioRenderClient_GetBuffer( render, bufsize, &data )) < 0) return fail( "GetBuffer(prefill)", hr );
        phase = fill( data, bufsize, fmt, phase );
        if ((hr = IAudioRenderClient_ReleaseBuffer( render, bufsize, 0 )) < 0) return fail( "ReleaseBuffer(prefill)", hr );
        say( "prefill %u frames readback=%.1f", bufsize, readback( data, bufsize, fmt ) );
    }
    if ((hr = IAudioClient_Start( client )) < 0) return fail( "Start", hr );

    for (sec = 0; sec < SECONDS; sec++)
    {
        ULONGLONG start = now_ms();
        UINT32 signals = 0, timeouts = 0, released = 0, zero_reads = 0, writes = 0;
        double read_sum = 0;
        while (now_ms() - start < 1000)
        {
            BYTE *data;
            DWORD wait = WaitForSingleObject( event, WAIT_MS );
            if (wait == WAIT_OBJECT_0) signals++;
            else if (wait == WAIT_TIMEOUT) timeouts++;
            else { say( "wait returned %lu", (unsigned long)wait ); bad = 1; break; }
            if ((hr = IAudioClient_GetCurrentPadding( client, &padding )) < 0) return fail( "GetCurrentPadding", hr );
            if (!(avail = bufsize - padding)) continue;
            if ((hr = IAudioRenderClient_GetBuffer( render, avail, &data )) < 0) return fail( "GetBuffer", hr );
            phase = fill( data, avail, fmt, phase );
            if ((hr = IAudioRenderClient_ReleaseBuffer( render, avail, 0 )) < 0) return fail( "ReleaseBuffer", hr );
            {
                double r = readback( data, avail, fmt );
                read_sum += r; if (r == 0) zero_reads++;
            }
            released += avail; writes++;
        }
        if (clock) IAudioClock_GetPosition( clock, &pos, NULL );
        say( "sec %d signals=%u timeouts=%u writes=%u released=%u padding=%u pos=%llu readback_avg=%.4f zero_reads=%u",
             sec, signals, timeouts, writes, released, padding, (unsigned long long)pos,
             released ? read_sum / ((double)released * fmt->nChannels) : 0.0, zero_reads );
        if (!signals || zero_reads || !released) bad = 1;
    }
    IAudioClient_Stop( client );
    say( bad ? "RESULT FAIL" : "RESULT PASS" );
    if (log_file) fclose( log_file );
    return bad;
}
