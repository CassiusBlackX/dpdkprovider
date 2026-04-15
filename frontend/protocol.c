#include <rte_crypto.h>
#include <rte_crypto_asym.h>
#include <rte_cryptodev.h>
#include <rte_eal.h>
#include <rte_lcore.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>
#include <rte_ring.h>
#include <generic/rte_pause.h>

#include <defs.h>
#include <log.h>
#include <openssl/crypto.h>

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "protocol.h"

#define VCPROV_MAX_CDEVS 64
#define VCPROV_WAIT_SPINS 2000000u
#define VCPROV_MEMPOOL_CACHE_SIZE 256
#define VCPROV_SYM_SESSION_POOL_NUM_ELEMS 512
#define VCPROV_ASYM_SESSION_POOL_NUM_ELEMS 512
#define VCPROV_CRYPTO_OP_POOL_SIZE 8192
#define VCPROV_CRYPTO_MBUF_NUM 2048
#define VCPROV_CRYPTO_MBUF_SIZE 32768
#define VCPROV_QP_DESC 2048

struct rte_ring *tx_ring;
struct rte_ring *rx_ring;
struct rte_mempool *sym_crypto_session_pool;
struct rte_mempool *asym_crypto_session_pool;
struct rte_mempool *crypto_op_mempool;
struct rte_mempool *pktmbuf_mempool;

typedef struct {
  int initialized;
  pid_t owner_pid;
  uint8_t cdev_id;
  uint16_t qp_id;
  unsigned int prefix_idx;
  char prefix_name[32];
  char prefix_dir[128];
} dpdkprov_runtime;

static dpdkprov_runtime g_rt;
static pthread_mutex_t g_rt_lock = PTHREAD_MUTEX_INITIALIZER;

static int dpdkprov_pick_prefix(unsigned int *idx_out, char *name_buf,
                              size_t name_buf_len, char *dir_buf,
                              size_t dir_buf_len) {
  struct stat st;
  unsigned int idx;

  if (mkdir("/tmp/dpdk", 0755) != 0 && errno != EEXIST) {
    log_error("failed to create /tmp/dpdk: %s", strerror(errno));
    return 0;
  }

  if (stat("/tmp/dpdk", &st) != 0 || !S_ISDIR(st.st_mode)) {
    log_error("/tmp/dpdk is not available");
    return 0;
  }

  for (idx = 1; idx < 1000; idx++) {
    char name[32];
    char dir_path[128];

    snprintf(name, sizeof(name), "dpdkprov%02u", idx);
    snprintf(dir_path, sizeof(dir_path), "/tmp/dpdk/%s", name);

    if (mkdir(dir_path, 0755) == 0) {
      *idx_out = idx;
      OPENSSL_strlcpy(name_buf, name, name_buf_len);
      OPENSSL_strlcpy(dir_buf, dir_path, dir_buf_len);
      return 1;
    }

    if (errno != EEXIST) {
      log_error("failed to create prefix directory %s: %s", dir_path,
                strerror(errno));
      return 0;
    }
  }

  log_error("no available dpdkprovXX prefix slot");
  return 0;
}

static int dpdkprov_prepare_mempools(uint8_t cdev_id) {
  size_t session_size;

  session_size = rte_cryptodev_sym_get_private_session_size(cdev_id);
  sym_crypto_session_pool = rte_cryptodev_sym_session_pool_create(
      SYM_CRYPTO_SESS_MP_NAME, VCPROV_SYM_SESSION_POOL_NUM_ELEMS,
      session_size, VCPROV_MEMPOOL_CACHE_SIZE, 0, rte_socket_id());
  if (sym_crypto_session_pool == NULL) {
    log_error("failed to create sym session pool");
    return 0;
  }

  asym_crypto_session_pool = rte_cryptodev_asym_session_pool_create(
      ASYM_CRYPTO_SESS_MP_NAME, VCPROV_ASYM_SESSION_POOL_NUM_ELEMS,
      VCPROV_MEMPOOL_CACHE_SIZE, 0, rte_socket_id());
  if (asym_crypto_session_pool == NULL) {
    log_error("failed to create asym session pool");
    return 0;
  }

  crypto_op_mempool = rte_crypto_op_pool_create(
      CRYPTO_OP_MP_NAME, RTE_CRYPTO_OP_TYPE_UNDEFINED, VCPROV_CRYPTO_OP_POOL_SIZE,
      VCPROV_MEMPOOL_CACHE_SIZE, 16, rte_socket_id());
  if (crypto_op_mempool == NULL) {
    log_error("failed to create crypto op pool");
    return 0;
  }

  pktmbuf_mempool = rte_pktmbuf_pool_create(
      CRYPTO_MBUF_MP_NAME, VCPROV_CRYPTO_MBUF_NUM, VCPROV_MEMPOOL_CACHE_SIZE,
      sizeof(struct rte_crypto_op), VCPROV_CRYPTO_MBUF_SIZE, rte_socket_id());
  if (pktmbuf_mempool == NULL) {
    log_error("failed to create pktmbuf pool");
    return 0;
  }

  return 1;
}

bool dpdkprov_fe_protocol_engine_init(char *unused_socket_file_path) {
  uint8_t cdev_ids[VCPROV_MAX_CDEVS] = {0};
  unsigned int prefix_idx = 0;
  char prefix_name[32] = {0};
  char prefix_dir[128] = {0};
  char file_prefix_arg[64] = {0};
  char lcore_str[16] = {0};
  char *argv[8] = {0};
  int argc = 0;
  int eal_ret;
  uint8_t num_cdev;
  struct rte_cryptodev_config conf = {0};
  struct rte_cryptodev_qp_conf qp_conf = {0};

  (void)unused_socket_file_path;

  pthread_mutex_lock(&g_rt_lock);

  if (g_rt.initialized && g_rt.owner_pid == getpid()) {
    pthread_mutex_unlock(&g_rt_lock);
    return true;
  }

  if (!dpdkprov_pick_prefix(&prefix_idx, prefix_name, sizeof(prefix_name), prefix_dir,
                          sizeof(prefix_dir))) {
    pthread_mutex_unlock(&g_rt_lock);
    return false;
  }

  snprintf(file_prefix_arg, sizeof(file_prefix_arg), "--file-prefix=%s",
           prefix_name);
  snprintf(lcore_str, sizeof(lcore_str), "%u", prefix_idx);

  argv[argc++] = "dpdkprov";
  argv[argc++] = "--vdev";
  argv[argc++] = "crypto_uadk";
  argv[argc++] = file_prefix_arg;
  argv[argc++] = "-l";
  argv[argc++] = lcore_str;

  log_info("dpdkprov rte_eal_init with %s and lcore=%s", file_prefix_arg,
           lcore_str);
  eal_ret = rte_eal_init(argc, argv);
  if (eal_ret < 0) {
    log_error("rte_eal_init failed for prefix %s", prefix_name);
    rmdir(prefix_dir);
    pthread_mutex_unlock(&g_rt_lock);
    return false;
  }

  num_cdev = rte_cryptodev_devices_get("crypto_uadk", cdev_ids,
                                       VCPROV_MAX_CDEVS);
  if (num_cdev == 0) {
    log_error("no crypto_uadk cryptodev found");
    pthread_mutex_unlock(&g_rt_lock);
    return false;
  }

  g_rt.cdev_id = cdev_ids[0];
  g_rt.qp_id = 0;

  if (!dpdkprov_prepare_mempools(g_rt.cdev_id)) {
    pthread_mutex_unlock(&g_rt_lock);
    return false;
  }

  conf.nb_queue_pairs = 1;
  conf.socket_id = rte_socket_id();
  if (rte_cryptodev_configure(g_rt.cdev_id, &conf) < 0) {
    log_error("rte_cryptodev_configure failed");
    pthread_mutex_unlock(&g_rt_lock);
    return false;
  }

  qp_conf.nb_descriptors = VCPROV_QP_DESC;
  qp_conf.mp_session = sym_crypto_session_pool;
  if (rte_cryptodev_queue_pair_setup(g_rt.cdev_id, g_rt.qp_id, &qp_conf,
                                     rte_socket_id()) < 0) {
    log_error("rte_cryptodev_queue_pair_setup failed");
    pthread_mutex_unlock(&g_rt_lock);
    return false;
  }

  if (rte_cryptodev_start(g_rt.cdev_id) < 0) {
    log_error("rte_cryptodev_start failed");
    pthread_mutex_unlock(&g_rt_lock);
    return false;
  }

  g_rt.prefix_idx = prefix_idx;
  OPENSSL_strlcpy(g_rt.prefix_name, prefix_name, sizeof(g_rt.prefix_name));
  OPENSSL_strlcpy(g_rt.prefix_dir, prefix_dir, sizeof(g_rt.prefix_dir));
  g_rt.owner_pid = getpid();
  g_rt.initialized = 1;

  log_info("dpdkprov runtime initialized with cdev=%u file-prefix=%s lcore=%u",
           g_rt.cdev_id, g_rt.prefix_name, g_rt.prefix_idx);

  pthread_mutex_unlock(&g_rt_lock);
  return true;
}

void dpdkprov_fe_protocol_engine_cleanup(void) {
  pthread_mutex_lock(&g_rt_lock);

  if (g_rt.initialized) {
    rte_cryptodev_stop(g_rt.cdev_id);

    if (sym_crypto_session_pool != NULL) {
      rte_mempool_free(sym_crypto_session_pool);
      sym_crypto_session_pool = NULL;
    }
    if (asym_crypto_session_pool != NULL) {
      rte_mempool_free(asym_crypto_session_pool);
      asym_crypto_session_pool = NULL;
    }
    if (crypto_op_mempool != NULL) {
      rte_mempool_free(crypto_op_mempool);
      crypto_op_mempool = NULL;
    }
    if (pktmbuf_mempool != NULL) {
      rte_mempool_free(pktmbuf_mempool);
      pktmbuf_mempool = NULL;
    }

    if (g_rt.prefix_dir[0] != '\0') {
      rmdir(g_rt.prefix_dir);
    }

    memset(&g_rt, 0, sizeof(g_rt));
  }

  pthread_mutex_unlock(&g_rt_lock);
}

static struct rte_cryptodev_asym_session *dpdkprov_create_asym_session(
    const rsa_session_data *sess_data) {
  struct rte_crypto_rsa_xform rsa_xform = {0};
  struct rte_crypto_asym_xform asym_xform = {0};
  int has_qt_private;
  int has_exp_private;
  struct rte_cryptodev_asym_session *sess = NULL;

  if (sess_data == NULL || sess_data->key_data.n_len == 0 ||
      sess_data->key_data.e_len == 0) {
    return NULL;
  }

  has_qt_private = sess_data->key_data.has_qt_private &&
                   sess_data->key_data.p_len > 0 &&
                   sess_data->key_data.q_len > 0 &&
                   sess_data->key_data.dP_len > 0 &&
                   sess_data->key_data.dQ_len > 0 &&
                   sess_data->key_data.qInv_len > 0;
  has_exp_private = sess_data->key_data.d_len > 0;

  rsa_xform.key_type = RTE_RSA_KEY_TYPE_EXP;
  rsa_xform.n.data = (uint8_t *)sess_data->key_data.n;
  rsa_xform.n.length = sess_data->key_data.n_len;
  rsa_xform.e.data = (uint8_t *)sess_data->key_data.e;
  rsa_xform.e.length = sess_data->key_data.e_len;
  rsa_xform.d.data = (uint8_t *)sess_data->key_data.d;
  rsa_xform.d.length = sess_data->key_data.d_len;
  rsa_xform.padding.type = sess_data->pad_type;
  rsa_xform.padding.hash = sess_data->hash_alg;
  rsa_xform.padding.mgf1hash = sess_data->mgf1_hash_alg;
  rsa_xform.padding.pss_saltlen = sess_data->pss_saltlen;

  if (has_qt_private) {
    rsa_xform.key_type = RTE_RSA_KEY_TYPE_QT;
    rsa_xform.qt.p.data = (uint8_t *)sess_data->key_data.p;
    rsa_xform.qt.p.length = sess_data->key_data.p_len;
    rsa_xform.qt.q.data = (uint8_t *)sess_data->key_data.q;
    rsa_xform.qt.q.length = sess_data->key_data.q_len;
    rsa_xform.qt.dP.data = (uint8_t *)sess_data->key_data.dP;
    rsa_xform.qt.dP.length = sess_data->key_data.dP_len;
    rsa_xform.qt.dQ.data = (uint8_t *)sess_data->key_data.dQ;
    rsa_xform.qt.dQ.length = sess_data->key_data.dQ_len;
    rsa_xform.qt.qInv.data = (uint8_t *)sess_data->key_data.qInv;
    rsa_xform.qt.qInv.length = sess_data->key_data.qInv_len;
  } else if (!has_exp_private) {
    rsa_xform.d.data = NULL;
    rsa_xform.d.length = 0;
  }

  asym_xform.next = NULL;
  asym_xform.xform_type = RTE_CRYPTO_ASYM_XFORM_RSA;
  asym_xform.rsa = rsa_xform;

  if (rte_cryptodev_asym_session_create(g_rt.cdev_id, &asym_xform,
                                        asym_crypto_session_pool,
                                        (void **)&sess) != 0 ||
      sess == NULL) {
    log_error("rte_cryptodev_asym_session_create failed");
    return NULL;
  }

  return sess;
}

bool dpdkprov_fe_protocol_create_sess(rsa_session_data *ctx) {
  if (ctx == NULL || !g_rt.initialized) {
    return false;
  }

  ctx->sess = dpdkprov_create_asym_session(ctx);
  return ctx->sess != NULL;
}

bool dpdkprov_fe_protocol_remove_sess(rsa_session_data *ctx) {
  if (ctx == NULL || ctx->sess == NULL || !g_rt.initialized) {
    return false;
  }

  rte_cryptodev_asym_session_free(g_rt.cdev_id, ctx->sess);
  ctx->sess = NULL;
  return true;
}

bool dpdkprov_fe_submit_op_sync(struct rte_crypto_op *op) {
  struct rte_crypto_op *deq_ops[1] = {0};
  uint16_t nb;
  uint32_t spins = 0;

  if (op == NULL || !g_rt.initialized) {
    return false;
  }

  do {
    nb = rte_cryptodev_enqueue_burst(g_rt.cdev_id, g_rt.qp_id, &op, 1);
    if (nb == 1) {
      break;
    }
    rte_pause();
  } while (++spins < VCPROV_WAIT_SPINS);

  if (nb != 1) {
    log_error("enqueue burst failed");
    return false;
  }

  spins = 0;
  do {
    nb = rte_cryptodev_dequeue_burst(g_rt.cdev_id, g_rt.qp_id, deq_ops, 1);
    if (nb == 1 && deq_ops[0] == op) {
      return true;
    }
    if (nb == 1 && deq_ops[0] != op) {
      rte_crypto_op_free(deq_ops[0]);
    }
    if ((spins & 0x3f) == 0) {
      sched_yield();
    } else {
      rte_pause();
    }
  } while (++spins < VCPROV_WAIT_SPINS);

  log_error("dequeue burst timeout");
  return false;
}

bool dpdkprov_fe_wait_dequeue(struct rte_ring *ring, void **obj) {
  (void)ring;
  (void)obj;
  return false;
}

bool dpdkprov_fe_wait_dequeue_op(struct rte_ring *ring,
                               struct rte_crypto_op *expected,
                               struct rte_crypto_op **obj) {
  (void)ring;
  if (obj != NULL) {
    *obj = expected;
  }
  return dpdkprov_fe_submit_op_sync(expected);
}

bool dpdkprov_fe_wait_dequeue_request(struct rte_ring *ring, void **obj,
                                    uint64_t request_id) {
  (void)ring;
  (void)obj;
  (void)request_id;
  return false;
}
