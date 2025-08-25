#include "fota_service.h"
#include <zephyr/device.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>

LOG_MODULE_REGISTER(MAIN, CONFIG_LOG_DEFAULT_LEVEL);

static uint8_t chunk_header[] = {
    0x3D, 0xB8, 0xF3, 0x96, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00,
    0x00, 0x94, 0x12, 0x0B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

void fota_svc_cb(fota_svc_evt_t evt) {

  switch (evt.event) {
  case FOTA_EVT_CHUNK_WRITE_READY:
    break;
  case FOTA_EVT_CHUNK_WRITE_FAIL:
    break;
  default:
    break;
  }
}

void fill_with_header_and_pattern(uint8_t *buffer, size_t buf_size,
                                  const uint8_t *header, size_t header_size) {
  if (header_size > buf_size) {
    return;
  }

  // Add header
  memcpy(buffer, header, header_size);

  // Fill the remaining part with the pattern 01010101 (0x55)
  for (size_t i = header_size; i < buf_size; i++) {
    buffer[i] = 0x55;
  }
}

static fota_chunk_t chunk;

int main(void) {

  fota_svc_init(&fota_svc_cb);
  size_t image_size = 4096;
  if (fota_svc_start(image_size) != 0) {
    LOG_ERR("Failed to start fota with img size %d", image_size);
    return -1;
  }

  fill_with_header_and_pattern(chunk.buffer, 4096, chunk_header,
                               sizeof(chunk_header));

  chunk.chunk_id = 0;
  chunk.chunk_size = sizeof(chunk.buffer);

  if (fota_svc_chunk_save(&chunk, 1) != 0) {
    LOG_ERR("Failed to save FOTA chunk");
  }

  for (;;) {
    k_sleep(K_SECONDS(1));
  }
}