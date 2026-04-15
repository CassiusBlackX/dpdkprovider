# dpdkprov

`dpdkprov` 是一个基于 DPDK 的 OpenSSL Provider 插件，支持高性能的 RSA 加解密与签名操作，适用于需要硬件加速或高吞吐量密码学运算的场景。

## 主要特性

- 实现 OpenSSL 3.x Provider 接口，支持 RSA 算法。
- 基于 DPDK (Data Plane Development Kit) 框架，利用其高性能加速能力。
- 支持对称与非对称加密会话管理。
- 提供性能测试脚本，支持多进程并发测试。
- 集成 xxHash 和 log_c 作为第三方依赖。

## 目录结构

- `frontend/`：Provider 实现核心代码（如 provider.c、rsa_sign.c、protocol.c 等）。
- `include/`：公共头文件。
- `tests/`：测试用例，包括 RSA 加解密和签名验证测试。
- `scripts/`：性能测试脚本（如 run_speed.sh、run_speed_8proc.sh）。
- `third_party/`：第三方依赖（xxHash、log_c）。
- `CMakeLists.txt`：CMake 构建脚本。

## 构建方法

1. 安装依赖：DPDK、OpenSSL 3.x、CMake 3.20+。
2. 编译项目：

	 ```sh
	 cmake -S . -B build
	 cmake --build build -j
	 ```

3. 运行测试：

	 ```sh
	 cd build
	 ctest
	 ```

## 性能测试

- 单进程测试：

	```sh
	./scripts/run_speed.sh
	```

- 8 进程并发测试：

	```sh
	./scripts/run_speed_8proc.sh
	```

## 许可证

本项目遵循 MIT 许可证，详见 LICENSE 文件。
