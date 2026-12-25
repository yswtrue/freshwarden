# NixOS Flake 安装与 Cachix 二进制缓存配置

FreshWarden 提供了 [flake.nix](../flake.nix)，仅暴露纯净的软件包输出（`packages.<system>.default`、`packages.<system>.freshwarden` 与 `overlays.default`），支持 `x86_64-linux` 和 `aarch64-linux`，不附带额外的 NixOS / Home Manager 模块。

构建产物会自动打包同目录的 `freshwarden`（Flutter 桌面端）、`fw-agent`、`fw`（CLI 与 Native Messaging 桥接）、`lib/libfw_frb.so`，以及 `.desktop` 启动器与 32x32 / 256x256 图标，并已通过 `PATH` 后缀兜底包装了剪贴板（`wl-clipboard`、`xclip`）、TOTP 二维码截图（`grim`、`slurp`、`maim`）、Auto-Type（`xdotool`、`ydotool`）与基础命令（`coreutils`），同时包装好 `libayatana-appindicator`、`keybinder3`、`libsecret` 等运行时依赖库。

> **可选系统服务提示**：以下能力依赖 NixOS 系统级服务或 setuid wrapper，无法打进软件包本身，按需在 `configuration.nix` 中开启：
> - **指纹生物识别解锁**：`services.fprintd.enable = true;`（并配合系统 `/run/wrappers/bin/pkexec`）。
> - **Wayland Auto-Type**：`programs.ydotool.enable = true;`（用于运行 `ydotoold` 守护进程）。

---

## 1. 配置 Cachix 二进制缓存（推荐先配）

完整从源码编译 Rust + Flutter 耗时较长，建议提前信任 `yswtrue` 的 Cachix 缓存：

- **Substituter**：`https://yswtrue.cachix.org`
- **Public Key**：`yswtrue.cachix.org-1:gj0rqNfoUDXMNPgM/zMxaFb+rvqwPbiUs9Wj4CZZr0U=`

### 方式 A：写入 NixOS 系统配置（推荐）

在 `configuration.nix`（或对应 NixOS module）中加入：

```nix
{
  nix.settings = {
    extra-substituters = [ "https://yswtrue.cachix.org" ];
    extra-trusted-public-keys = [
      "yswtrue.cachix.org-1:gj0rqNfoUDXMNPgM/zMxaFb+rvqwPbiUs9Wj4CZZr0U="
    ];
  };
}
```

> 说明：首次添加后需先应用一次系统配置（`sudo nixos-rebuild switch`）或确保当前用户在 `nix.settings.trusted-users` 中，之后再构建 FreshWarden 就会自动命中缓存。

### 方式 B：临时命令自动信任 `flake.nix` 中的 `nixConfig`

`flake.nix` 已内置 `nixConfig`，临时运行或构建时加上 `--accept-flake-config` 即可（同样要求当前用户是 `trusted-user`）：

```bash
nix run --accept-flake-config github:yswtrue/freshwarden
```

### 重要：缓存命中注意事项

在自己的系统 `flake.nix` 中引用 FreshWarden 时，**不要**设置 `inputs.nixpkgs.follows = "nixpkgs"`。一旦覆盖了 `nixpkgs` 输入，derivation hash 会与 CI 推送缓存时的 `flake.lock` 不一致，导致无法命中 Cachix 并退回本地从源码编译。

---

## 2. 在其他 NixOS 配置中引用并安装

### 方式 A：直接通过 `inputs.freshwarden.packages` 安装

```nix
# flake.nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    freshwarden.url = "github:yswtrue/freshwarden";
    # 请勿添加 inputs.nixpkgs.follows = "nixpkgs"，以免错过 Cachix 二进制缓存
  };

  outputs = { self, nixpkgs, freshwarden, ... }: {
    nixosConfigurations.my-host = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux"; # 或 "aarch64-linux"
      specialArgs = { inherit freshwarden; };
      modules = [
        ./configuration.nix
      ];
    };
  };
}
```

```nix
# configuration.nix
{ pkgs, freshwarden, ... }: {
  environment.systemPackages = [
    freshwarden.packages.${pkgs.stdenv.hostPlatform.system}.default
  ];
}
```

### 方式 B：通过 `overlays.default` 注入 `pkgs.freshwarden`

```nix
# configuration.nix（假设已通过 specialArgs 传入 freshwarden）
{ pkgs, freshwarden, ... }: {
  nixpkgs.overlays = [ freshwarden.overlays.default ];

  environment.systemPackages = [
    pkgs.freshwarden
  ];
}
```

### 方式 C：临时运行或 `nix profile` 安装

```bash
# 临时运行
nix run github:yswtrue/freshwarden

# 安装到用户 profile
nix profile install github:yswtrue/freshwarden
```

---

## 3. 维护者：GitHub Actions 自动推送缓存

仓库已配置 [.github/workflows/nix-cache.yml](../.github/workflows/nix-cache.yml)，在 `main` 分支的 `CI (Static Checks & Unit Tests)` 全部通过后自动触发（或通过 `workflow_dispatch` 手动触发），构建 `x86_64-linux` 与 `aarch64-linux` 并推送到 Cachix 的 `yswtrue` 缓存。

### 启用自动推送步骤

1. 登录 [Cachix](https://app.cachix.org/) 并打开 `yswtrue` 缓存。
2. 创建一个具有写入权限的 Auth Token。
3. 在 GitHub 仓库进入 **Settings → Secrets and variables → Actions → New repository secret**：
   - Name: `CACHIX_AUTH_TOKEN`
   - Secret: 粘贴上一步创建的 Token

> 若未配置 `CACHIX_AUTH_TOKEN`，`cachix/cachix-action` 仍会以只读模式运行并跳过推送，不会导致 CI 报错。

### 本地手动推送缓存（可选）

```bash
cachix authtoken <YOUR_CACHIX_AUTH_TOKEN>
cachix watch-exec yswtrue -- nix build .#freshwarden -L
```

### 更新 `flake.lock`

当需要跟随最新 `nixos-unstable`（例如更新 Flutter / Rust / 系统库）时：

```bash
nix flake update
nix build .#freshwarden -L
```

提交更新后的 `flake.lock` 并推送到 `main`，GitHub Actions 会自动重建并更新 Cachix 缓存。
