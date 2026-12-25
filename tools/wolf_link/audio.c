// Exercise the staged loader and mixer entry without game assets or a running host.
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define WOLF_HOST_H
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef int8_t s8;
typedef int16_t s16;
typedef int32_t s32;
typedef float f32;
typedef double f64;
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#include "wolf_audio.h"

static int reads, allocations, live, failAt;
static void ProbeMixer(void);

static void* BankAlloc(size_t count, size_t size) {
    ProbeMixer();
    if (++allocations == failAt) return NULL;
    void* ptr = calloc(count, size);
    if (ptr) live++;
    return ptr;
}

static void BankFree(void* ptr) {
    if (ptr) live--;
    free(ptr);
}

#define calloc BankAlloc
#define free BankFree
#include "wolf_audio_data.c"
#undef calloc
#undef free

// Stub the DSP after the real callback's readiness check.
void WolfOot_ReadLiveState(void) { reads++; }
static u32 sPendingRead;
static f32 sPendingLeft[WOLF_AUDIO_SUBFRAME], sPendingRight[WOLF_AUDIO_SUBFRAME];
static void ReadCommands(void) {}
static void ComputeVoicesForUpdate(u32 count) { (void)count; }
static void RenderSubframe(void) { sPendingRead = 0; }
static s16 MixSample(s16 original, f32 delta) { return original; }
#include "mixer.inc"

static void ProbeMixer(void) {
    s16 stereo[] = { 11, -5 };
    assert(!WolfAudio_IsReady());
    MixWolfVoice(stereo, 1);
    assert(!reads && stereo[0] == 11 && stereo[1] == -5);
}

static void AssertSilent(void) {
    ProbeMixer();
    assert(!live && !gSounds && !gSoundCount && !gWolfAudio.sequences);
    assert(!gWolfAudio.envelope && !gWolfAudio.oscillators && !gWolfAudio.waves);
    assert(!gWolfAudio.instruments && !gWolfAudio.regions);
}

int main(void) {
    // One named sound and a byte of sequence data, all other tables empty.
    u8 blob[WOLF_BLOB_AUDIO_HEADER_SIZE + WOLF_BLOB_SOUND_SIZE + 1] = { 0 };
    blob[8 * WOLF_BLOB_AUDIO_SOUNDS] = 1;
    blob[8 * WOLF_BLOB_AUDIO_SOUNDS + 4] = WOLF_BLOB_AUDIO_HEADER_SIZE;
    blob[WOLF_BLOB_AUDIO_HEADER_SIZE] = 'A';
    blob[8 * WOLF_BLOB_AUDIO_SEQUENCES] = 1;
    blob[8 * WOLF_BLOB_AUDIO_SEQUENCES + 4] = sizeof(blob) - 1;
    AssertSilent();
    assert(!WolfAudio_Load(NULL, 0, sizeof(blob)));
    assert(!WolfAudio_Load(blob, 1, WOLF_BLOB_AUDIO_HEADER_SIZE));
    AssertSilent();

    for (failAt = 1; failAt <= 6; failAt++) {
        allocations = 0;
        assert(!WolfAudio_Load(blob, 0, sizeof(blob)));
        AssertSilent();
    }
    failAt = 0;
    // A truncated last table used to leave the sound pointer visible to the mixer.
    blob[8 * WOLF_BLOB_AUDIO_INSTRUMENTS] = 10;
    assert(!WolfAudio_Load(blob, 0, sizeof(blob)));
    AssertSilent();
    blob[8 * WOLF_BLOB_AUDIO_INSTRUMENTS] = 0;
    memset(blob + WOLF_BLOB_AUDIO_HEADER_SIZE, 'A', WOLF_BLOB_SOUND_NAME_SIZE);
    assert(!WolfAudio_Load(blob, 0, sizeof(blob)));
    AssertSilent();

    blob[WOLF_BLOB_AUDIO_HEADER_SIZE + 1] = 0;
    assert(WolfAudio_Load(blob, 0, sizeof(blob)));
    assert(WolfAudio_IsReady() && gSoundCount == 1 && !strcmp(gSounds[0].name, "A"));
    assert(live == 6 && gWolfAudio.sequences == blob + sizeof(blob) - 1);
    s16 stereo[2] = { 0 };
    MixWolfVoice(stereo, 1);
    assert(reads == 1);
    WolfSound* original = gSounds;
    assert(WolfAudio_Load(blob, 0, sizeof(blob)) && gSounds == original && live == 6);
    return 0;
}
