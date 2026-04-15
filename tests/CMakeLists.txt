add_executable(dltest dltest.c)
target_link_libraries(dltest PRIVATE dl)
target_compile_definitions(dltest PRIVATE
  "PROJECT_BUILD_DIR=\"${CMAKE_BINARY_DIR}\""
)

add_executable(vcprov_asym_cipher_test vcprov_asym_cipher_test.c)
target_link_libraries(vcprov_asym_cipher_test PRIVATE
  OpenSSL::Crypto
  OpenSSL::SSL
)
target_compile_definitions(vcprov_asym_cipher_test PRIVATE
  "CMAKE_CURRENT_SOURCE_PATH=\"${CMAKE_CURRENT_SOURCE_DIR}\""
)

add_executable(vcprov_sign_verify_test vcprov_sign_verify_test.c)
target_link_libraries(vcprov_sign_verify_test PRIVATE
  OpenSSL::Crypto
  OpenSSL::SSL
)
target_compile_definitions(vcprov_sign_verify_test PRIVATE
  "CMAKE_CURRENT_SOURCE_PATH=\"${CMAKE_CURRENT_SOURCE_DIR}\""
)
