#include "fota_service.h"
#include "zephyr/kernel.h"
#include "zephyr/settings/settings.h"
#include "zephyr/storage/flash_map.h"
#include <mbedtls/sha256.h>
#include <string.h>
#include <zephyr/logging/log.h>
#include <zephyr/logging/log_ctrl.h>
#include <zephyr/sys/util.h>
#if SHA256_VERIFICATION
#endif
#include <dfu/dfu_target_mcuboot.h>
#include <zephyr/sys/reboot.h>

const uint8_t *settings_storage = (uint8_t *)0xf2000;
#define READ_BUF_SIZE 256
#define MAX_IMAGE_SIZE (500 * 1024)
#define TOTAL_CHUNKS (MAX_IMAGE_SIZE / CHUNK_SIZE)

#define CHUNK_SAVE_DELAY_MS (0U)

#define SEC_TO_MS(sec) ((sec) * 1000U)

LOG_MODULE_REGISTER(FOTA_SVC, LOG_LEVEL_INF);

#define CONFIG_FOTA_SVC_PROGRESS 1
#define CONFIG_FOTA_DETAILED_LOG 1

static uint8_t mcuboot_flash_buf[CHUNK_SIZE] __aligned(4);

enum flags_e {
  FLAG_DOWNLOADING,
  FLAG_FIRST_FRAGMENT,
  FLAG_RESUME,
  FLAG_NEW_URI,
  FLAG_STOPPED,
  FLAG_CANCEL,
};
typedef enum {
  DOWNLOAD_EVT_CHUNK,
  DOWNLOAD_EVT_ERROR,
  DOWNLOAD_EVT_DONE,
  DOWNLOAD_EVT_STOPPED,
  DOWNLOAD_EVT_DEINITIALIZED,
  DOWNLOAD_EVT_REBOOT,
  DOWNLOAD_EVT_NUM
} download_event_e;

struct ota_data {
  struct k_work_delayable work; // Work structure for delayed execution
  size_t len;
  uint8_t __aligned(4) rx_chunk_buf[CHUNK_SIZE];
  enum dfu_target_image_type img_type; // Type of the image being downloaded
  size_t file_size;                    // Total file size
  uint32_t chunk_idx;                  // Current chunk index
  uint32_t delay_s;                    // Delay before executing action
  atomic_t flags;                      // State flags
  download_event_e download_event;     // Download event
};

static struct ota_data fota_ctx;

// Custom mutex properties
#define PROPS (2)
typedef struct props {
  char *key;
  void *val;
  size_t size;
} props_t;
volatile uint8_t module_id;
volatile uint32_t lock_count;

const props_t props[PROPS] = {[0] =
                                  {
                                      .key = "module_id",
                                      .val = (void *)&module_id,
                                      .size = sizeof(uint8_t),
                                  },
                              [1] = {
                                  .key = "lock_count",
                                  .val = (void *)&lock_count,
                                  .size = sizeof(uint32_t),
                              }};

#define FOTA_SVC_MOD_TREE_NAME_STR "fota_mutex"
#define FOTA_SVC_MOD_TREE_NAME_STR_SIZE (sizeof(FOTASVC_MOD_TREE_NAME_STR) - 1)
#define FOTA_SVC_MOD_MAX_NAME_SIZE 64

typedef struct {
  const uint8_t *address;
  uint8_t id;
} chunk_info_t;

static void (*cb)(fota_svc_evt_t evt);
static fota_svc_evt_t evt;

void delay_timer_handler(struct k_timer *timer) { sys_reboot(SYS_REBOOT_COLD); }

K_TIMER_DEFINE(delay_timer, delay_timer_handler, NULL);

void log_buffer_hexdump(const char *prefix, const uint8_t *buf, size_t len,
                        size_t max_log_chunk) {
#if CONFIG_FOTA_DETAILED_LOG
  if (!buf || len == 0) {
    LOG_WRN("Empty buffer in %s", prefix ? prefix : "log_buffer_hexdump");
    return;
  }

  size_t chunk_offset = 0;
  size_t chunk_num = 0;

  while (chunk_offset < len) {
    size_t part_len = len - chunk_offset;
    if (part_len > max_log_chunk) {
      part_len = max_log_chunk;
    }

    char msg[64];
    snprintf(msg, sizeof(msg), "%s part %zu (%zu bytes)",
             prefix ? prefix : "Buffer", ++chunk_num, part_len);

    LOG_HEXDUMP_INF(buf + chunk_offset, part_len, msg);

    chunk_offset += part_len;

    k_sleep(K_MSEC(300));
  }
#endif
}

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/flash.h>
#define SPI_FLASH_COMPAT jedec_spi_nor
const struct device *flash_dev = DEVICE_DT_GET_ONE(SPI_FLASH_COMPAT);
#if CONFIG_FOTA_THREAD

#else
static void fota_send_event(struct ota_data *ctx, download_event_e evt,
                            uint32_t delay_ms) {
  ctx->download_event = evt;
  k_work_schedule(&ctx->work, K_MSEC(delay_ms));
}

int fota_svc_chunk_save(const fota_chunk_t *p_chunk, uint8_t id) {
  if (!p_chunk || p_chunk->chunk_size == 0 ||
      p_chunk->chunk_size > CHUNK_SIZE) {
    return -EINVAL;
  }

  memcpy(fota_ctx.rx_chunk_buf, p_chunk->buffer, p_chunk->chunk_size);
  fota_ctx.chunk_idx = p_chunk->chunk_id;
  fota_ctx.len = p_chunk->chunk_size;

  fota_send_event(&fota_ctx, DOWNLOAD_EVT_CHUNK, CHUNK_SAVE_DELAY_MS);
  return 0;
}

static int calc_sha256(const uint8_t *buf, size_t len, uint8_t *out_hash) {
  mbedtls_sha256_context ctx;
  mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx, 0); // 0 = SHA-256, 1 = SHA-224
  mbedtls_sha256_update(&ctx, buf, len);
  mbedtls_sha256_finish(&ctx, out_hash);
  mbedtls_sha256_free(&ctx);
  return 0;
}

static void ota_handler(struct k_work *item) {
  struct k_work_delayable *dwork = k_work_delayable_from_work(item);
  struct ota_data *data = CONTAINER_OF(dwork, struct ota_data, work);
  int err;
  uint8_t hash_in[32];
  uint8_t hash_in_verify[32];
  uint8_t hash_out[32];
  uint8_t hash_dfu[32];
  uint8_t tmp[CHUNK_SIZE];

  switch (data->download_event) {
  case DOWNLOAD_EVT_CHUNK: {
    if (!atomic_test_bit(&fota_ctx.flags, FLAG_DOWNLOADING)) {
      LOG_ERR("Download chunk received, but download not started");
      fota_send_event(data, DOWNLOAD_EVT_ERROR, 0);
      break;
    }
    size_t offset;
    // log_buffer_hexdump("OTA Chunk", data->rx_chunk_buf, data->len, 1024);
    /*
     */
    for (int i = 0; i < 50; i++) {
      LOG_INF("Dummy log");
    }
    calc_sha256(data->rx_chunk_buf, data->len, hash_in);
    LOG_HEXDUMP_INF(hash_in, sizeof(hash_in), "SHA-256 hash of chunk");

    if (atomic_test_and_clear_bit(&data->flags, FLAG_FIRST_FRAGMENT)) {
      if (data->file_size == 0) {
        LOG_ERR("Invalid file size");
        fota_send_event(data, DOWNLOAD_EVT_ERROR, 0);
        return;
      }

      data->img_type = dfu_target_img_type(data->rx_chunk_buf, data->len);
      if (data->img_type == DFU_TARGET_IMAGE_TYPE_NONE) {
        LOG_ERR("Unknown image type");
        fota_send_event(data, DOWNLOAD_EVT_ERROR, 0);
        return;
      }

      LOG_INF("--->Image type: %d", data->img_type);

      err = dfu_target_init(data->img_type, 0, data->file_size, NULL);
      if (err == -EFBIG) {
        LOG_ERR("Image too big (%d bytes)", data->file_size);
        return;
      } else if (err < 0) {
        LOG_ERR("dfu_target_init failed: %d", err);
        fota_send_event(data, DOWNLOAD_EVT_ERROR, 0);
        return;
      }

      err = dfu_target_mcuboot_offset_get(&offset);
      if (err != 0) {
        LOG_ERR("Failed to get DFU offset: %d", err);
        fota_send_event(data, DOWNLOAD_EVT_ERROR, 0);
        return;
      }
      if (offset >= data->file_size) {
        LOG_WRN(
            "Ignoring chunk %u: DFU already complete (offset=%zu, size=%zu)",
            data->chunk_idx, offset, data->file_size);
        return;
      }

      if (offset != 0) {
        LOG_INF("DFU offset is not zero (%zu), resetting", offset);
        err = dfu_target_mcuboot_reset();
        if (err != 0) {
          LOG_ERR("Failed to reset DFU target: %d", err);
          fota_send_event(data, DOWNLOAD_EVT_ERROR, 0);
          return;
        }

        err = dfu_target_init(data->img_type, 0, data->file_size, NULL);
        if (err != 0) {
          LOG_ERR("Failed to reinitialize DFU target: %d", err);
          fota_send_event(data, DOWNLOAD_EVT_ERROR, 0);
          return;
        }
      }
    }

    size_t off_before, off_after;
    dfu_target_mcuboot_offset_get(&off_before);
    err = dfu_target_mcuboot_write(data->rx_chunk_buf, data->len);
    if (err != 0) {
      LOG_ERR("dfu_target_write failed: %d", err);
      dfu_target_mcuboot_done(false);
      fota_send_event(data, DOWNLOAD_EVT_ERROR, 0);
      return;
    }

    dfu_target_mcuboot_offset_get(&off_after);
    LOG_INF("offset: %zu -> %zu (len %zu)", off_before, off_after, data->len);

#if defined(CONFIG_FOTA_SVC_PROGRESS)
    err = dfu_target_mcuboot_offset_get(&offset);
    if (err == 0 && data->file_size > 0) {
      err = flash_read(flash_dev, offset - data->len, tmp, data->len);
      if (err) {
        LOG_ERR("flash_read failed: %d", err);
      } else {
        calc_sha256(mcuboot_flash_buf, data->len, hash_dfu);
        LOG_HEXDUMP_INF(hash_dfu, sizeof(hash_dfu), "SHA-256 DFU buffer");
        if (memcmp(hash_in, hash_dfu, sizeof(hash_in)) == 0) {
          LOG_INF("DFU target buffer for chunk %u verified OK",
                  data->chunk_idx);
        } else {
          LOG_ERR("DFU target buffer for chunk %u verification FAILED",
                  data->chunk_idx);
        }
        calc_sha256(data->rx_chunk_buf, data->len, hash_in_verify);
        if (memcmp(hash_in, hash_in_verify, sizeof(hash_in)) == 0) {
          LOG_INF("Chunk buffer in %u verified OK", data->chunk_idx);
          // log_buffer_hexdump("OTA saved Chunk", tmp, data->len, 1024);
        } else {
          LOG_ERR("Chunk %u verification FAILED", data->chunk_idx);
        }
        calc_sha256(tmp, data->len, hash_out);
        LOG_HEXDUMP_INF(hash_out, sizeof(hash_out), "SHA-256 OUT (flash)");
        if (memcmp(hash_in, hash_out, sizeof(hash_in)) == 0) {
          LOG_INF("Chunk %u verified OK", data->chunk_idx);
        } else {
          LOG_ERR("Chunk %u verification FAILED", data->chunk_idx);
        }
      }

      int progress = (offset * 100) / data->file_size;
      LOG_INF("FOTA progress: %d%% (%zu / %zu)", progress, offset,
              data->file_size);
    }
#endif
    evt.event = FOTA_EVT_CHUNK_WRITE_READY;
    evt.saved_chunk = data->chunk_idx;
    if (cb) {
      cb(evt);
    }
  } break;
  case DOWNLOAD_EVT_ERROR:
    LOG_ERR("Download error occurred");
    dfu_target_done(false);
    atomic_clear_bit(&fota_ctx.flags, FLAG_DOWNLOADING);
    evt.event = FOTA_EVT_CHUNK_WRITE_FAIL;
    evt.saved_chunk = data->chunk_idx;
    if (cb) {
      cb(evt);
    }
    break;
  case DOWNLOAD_EVT_DONE:
    LOG_INF("Download completed successfully");
    if (dfu_target_done(true) != 0) {
      LOG_ERR("dfu_target_done failed");
      break;
    }
    if (dfu_target_schedule_update(0) != 0) {
      LOG_ERR("dfu_target_schedule_update failed");
      break;
    }
    LOG_INF("Firmware update completed. Rebooting in %u sec...",
            fota_ctx.delay_s);
    fota_send_event(&fota_ctx, DOWNLOAD_EVT_REBOOT,
                    SEC_TO_MS(fota_ctx.delay_s));
    break;
  case DOWNLOAD_EVT_REBOOT:
    LOG_INF("Rebooting device now");
    sys_reboot(SYS_REBOOT_COLD);
    break;
  case DOWNLOAD_EVT_STOPPED:
    atomic_set_bit(&fota_ctx.flags, FLAG_STOPPED);
    break;
  case DOWNLOAD_EVT_DEINITIALIZED:
    /* Not implemented */
    break;

  default:
    break;
  }
}
#endif /* CONFIG_FOTA_THREAD */

int fota_svc_start(size_t image_size) {

  if (image_size == 0) {
    return -EINVAL;
  }
  int err;

  LOG_INF("Starting FOTA service with image size: %zu bytes", image_size);

  fota_ctx.file_size = image_size;
  atomic_clear(&fota_ctx.flags);
  atomic_set_bit(&fota_ctx.flags, FLAG_FIRST_FRAGMENT);
  atomic_set_bit(&fota_ctx.flags, FLAG_DOWNLOADING);
  fota_ctx.chunk_idx = 0;
  err =
      dfu_target_mcuboot_set_buf(mcuboot_flash_buf, sizeof(mcuboot_flash_buf));
  if (err) {
    LOG_ERR("%s failed to set MCUboot flash buffer %d", __func__, err);
    return err;
  }

  return EXIT_SUCCESS;
}

void fota_svc_init(void (*fota_svc_cb)(fota_svc_evt_t evt)) {

  k_work_init_delayable(&fota_ctx.work, ota_handler);
  LOG_INF("FOTA service initialized");

  return;
}