add_library(dpdkprov SHARED
  provider.c
  protocol.c
  rsa_local.c
  rsa_keymgmt_utils.c
  rsa_keymgmt.c
  rsa_enc_dec.c
  rsa_sign.c
)

target_include_directories(dpdkprov PRIVATE
  ${DPDK_INCLUDE_DIRS}
)

target_link_libraries(dpdkprov PRIVATE
  pthread
  ${DPDK_LIBRARIES}
  common
  log_c
  xxHash
  OpenSSL::Crypto
)

target_compile_options(dpdkprov PRIVATE ${DPDK_CFLAGS_OTHER})

if(DPDK_LIBRARY_DIRS)
  set_target_properties(dpdkprov PROPERTIES
    BUILD_RPATH "${DPDK_LIBRARY_DIRS}"
    INSTALL_RPATH "${DPDK_LIBRARY_DIRS}"
  )
endif()

set_target_properties(dpdkprov PROPERTIES
  PREFIX ""
  OUTPUT_NAME "dpdkprov"
)
