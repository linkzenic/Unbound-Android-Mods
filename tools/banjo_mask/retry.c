#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

typedef struct { void *data; uint16_t boneCount; } BkModel;
typedef float BkMatrix[4][4];
#define MODEL_COUNT 2
#define BANJO_MODEL_PLAYER 1
#define BANJO_MODEL_CONCERT 2
static const uint16_t kModelIds[MODEL_COUNT] = { BANJO_MODEL_PLAYER, BANJO_MODEL_CONCERT };
static BkModel sModels[MODEL_COUNT];
static BkMatrix *sBones;
static int failedModel, loads, frees, allocations;
static int rom;
static const int *BanjoRom_Get(void) { return &rom; }

static bool BkModel_Load(BkModel *model, uint16_t id) {
    loads++;
    assert(!model->data);
    if (id == failedModel) return false;
    model->data = &rom;
    model->boneCount = id == BANJO_MODEL_PLAYER ? 12 : 7;
    return true;
}

static void BkModel_Free(BkModel *model) {
    if (model->data) frees++;
    *model = (BkModel){0};
}

static void *AllocateBones(size_t count, size_t size) {
    allocations++;
    assert(count == 13 && size == sizeof(BkMatrix));
    return failedModel == -1 ? NULL : calloc(count, size);
}

#define calloc AllocateBones
#include "loader.inc"
#undef calloc

int main(int argc, char **argv) {
    assert(argc == 2);
    failedModel = atoi(argv[1]);
    assert(!BanjoBody_Load());
    assert(!sBones && !sModels[0].data && !sModels[1].data);
    assert(frees == (failedModel == -1 ? 2 : failedModel - 1));

    int previousAllocations = allocations;
    failedModel = 0;
    int previousLoads = loads;
    assert(BanjoBody_Load());
    assert(sBones && sModels[0].data && sModels[1].data);
    assert(loads == previousLoads + 2);
    BkMatrix *original = sBones;
    assert(BanjoBody_Load());
    assert(sBones == original && loads == previousLoads + 2);
    assert(allocations == previousAllocations + 1);
    free(sBones);
    return 0;
}
