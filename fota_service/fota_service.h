/** @copyright (C) 2024 Alnicko Lab OU. All rights reserved. */

/**
 * @file fota_service.h
 * This file provides an API of FOTA service. The service is used for writing an
 * image to device non-volatile storage and triggering device firmware update
 * procedure with a help of the Mcuboot bootloader
 *
 * @author Dmytro S.
 */

#include <stdint.h>
#include <stdlib.h>

#define CHUNK_SIZE 4096 //! Size of a single chunk

typedef struct {
  char buffer[CHUNK_SIZE];
  uint8_t chunk_id;
  size_t chunk_size;
} fota_chunk_t;

typedef enum {
  FOTA_EVT_CHUNK_WRITE_READY =
      0, //! The service is ready to receive a next chunk of data
  FOTA_EVT_CHUNK_WRITE_FAIL //! Failed to write the chunk
} fota_event_type_t;

typedef struct {
  fota_event_type_t event; //! Event type
  uint8_t saved_chunk;     //! The index of the saved chunk
} fota_svc_evt_t;

typedef enum {
  FOTA_DFU_STATUS_SUCCESS = 0,           //! There was successful DFU
  FOTA_DFU_STATUS_NO_PENDING_UPDATE = 1, //! There was no pending update
  FOTA_DFU_STATUS_BOOTLOADER_CHECKSUM,   //! Bootloader checksum failure
  FOTA_DFU_STATUS_BOOTLOADER_DOWNGRADE,  //! Bootloader downgrade attemp
  FOTA_DFU_STATUS_BOOTLOADER_SIGNATURE,  //! Bootloader signature check failure
  FOTA_DFU_STATUS_FAILURE, //! Generic error, DFU was not performed
} fota_svc_dfu_status_t;

void fota_svc_init(void (*fota_svc_cb)(fota_svc_evt_t evt));

int fota_svc_chunk_save(const fota_chunk_t *p_chunk, uint8_t id);

int fota_svc_start(size_t image_size);
