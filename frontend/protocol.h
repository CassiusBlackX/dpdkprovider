#ifndef VCPROV_GUEST_FE_PROTOCOL_H
#define VCPROV_GUEST_FE_PROTOCOL_H

#include <stdbool.h>
#include <stdint.h>

#include <rte_crypto.h>
#include <rte_ring.h>

#include "rsa.h"

bool vcprov_fe_protocol_engine_init(char *unused_socket_file_path);
void vcprov_fe_protocol_engine_cleanup(void);

bool vcprov_fe_protocol_create_sess(rsa_session_data *ctx);
bool vcprov_fe_protocol_remove_sess(rsa_session_data *ctx);

bool vcprov_fe_submit_op_sync(struct rte_crypto_op *op);

/* Legacy symbols kept for source compatibility with copied code. */
bool vcprov_fe_wait_dequeue(struct rte_ring *ring, void **obj);
bool vcprov_fe_wait_dequeue_op(struct rte_ring *ring,
                               struct rte_crypto_op *expected,
                               struct rte_crypto_op **obj);
bool vcprov_fe_wait_dequeue_request(struct rte_ring *ring, void **obj,
                                    uint64_t request_id);

extern struct rte_ring *tx_ring;
extern struct rte_ring *rx_ring;
extern struct rte_mempool *sym_crypto_session_pool;
extern struct rte_mempool *asym_crypto_session_pool;
extern struct rte_mempool *crypto_op_mempool;
extern struct rte_mempool *pktmbuf_mempool;

#endif
