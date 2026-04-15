add_executable(dltest dltest.c)
target_link_libraries(dltest PRIVATE dl)
target_compile_definitions(dltest PRIVATE
  "PROJECT_BUILD_DIR=\"${CMAKE_BINARY_DIR}\""
)

add_executable(dpdkprov_asym_cipher_test dpdkprov_asym_cipher_test.c)
target_link_libraries(dpdkprov_asym_cipher_test PRIVATE
  OpenSSL::Crypto
  OpenSSL::SSL
)
target_compile_definitions(dpdkprov_asym_cipher_test PRIVATE
  "CMAKE_CURRENT_SOURCE_PATH=\"${CMAKE_CURRENT_SOURCE_DIR}\""
)

add_executable(dpdkprov_sign_verify_test dpdkprov_sign_verify_test.c)
target_link_libraries(dpdkprov_sign_verify_test PRIVATE
  OpenSSL::Crypto
  OpenSSL::SSL
)
target_compile_definitions(dpdkprov_sign_verify_test PRIVATE
  "CMAKE_CURRENT_SOURCE_PATH=\"${CMAKE_CURRENT_SOURCE_DIR}\""
)
