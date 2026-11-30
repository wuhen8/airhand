#!/usr/bin/env bash
# ==============================================================================
# Airhand 一键同步上游代码并触发 GitHub 自动化构建脚本
#
# 用法:
#   ./sync-upstream.sh             # 自动拉取上游最新代码，变基保留登录页，推送并触发构建
#   ./sync-upstream.sh v0.4.2      # 指定构建的版本 Tag 为 v0.4.2
#   ./sync-upstream.sh --local     # 同步并同时在本地完成完整构建打包
# ==============================================================================

set -euo pipefail

UPSTREAM_URL="https://github.com/sqlpxc/airhand.git"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

# 颜色输出
GREEN="\033[1;32m"
YELLOW="\033[1;33m"
BLUE="\033[1;34m"
RED="\033[1;31m"
RESET="\033[0m"

info()  { echo -e "${BLUE}[INFO]${RESET} $*"; }
ok()    { echo -e "${GREEN}[OK]${RESET} $*"; }
warn()  { echo -e "${YELLOW}[WARN]${RESET} $*"; }
err()   { echo -e "${RED}[ERROR]${RESET} $*"; exit 1; }

# 参数解析
LOCAL_BUILD=false
CUSTOM_TAG=""

for arg in "$@"; do
    case "$arg" in
        --local)
            LOCAL_BUILD=true
            ;;
        v*)
            CUSTOM_TAG="$arg"
            ;;
        *)
            if [[ "$arg" =~ ^[0-9]+\.[0-9]+\.[0-9]+ ]]; then
                CUSTOM_TAG="v$arg"
            fi
            ;;
    esac
done

echo -e "${GREEN}====================================================${RESET}"
echo -e "${GREEN}    Airhand 一键同步上游与自动化构建脚本             ${RESET}"
echo -e "${GREEN}====================================================${RESET}"

# 1. 检查工作区是否有未提交的代码
if ! git diff-index --quiet HEAD --; then
    warn "当前工作区有未提交的改动，正在自动暂存 (git stash)..."
    git stash push -m "Auto-stashed by sync-upstream.sh at $(date +%Y%m%d%H%M%S)"
    STASHED=true
else
    STASHED=false
fi

# 2. 检查并配置 upstream 远程仓库
info "检查远程仓库配置..."
if ! git remote get-url upstream >/dev/null 2>&1; then
    info "添加上游仓库 upstream: $UPSTREAM_URL"
    git remote add upstream "$UPSTREAM_URL"
fi

ORIGIN_URL="$(git remote get-url origin 2>/dev/null || echo "")"
info "本地 origin: $ORIGIN_URL"
info "上游 upstream: $(git remote get-url upstream)"

# 3. 拉取上游最新代码与标签
info "从上游 (sqlpxc/airhand) 拉取最新分支与标签..."
git fetch upstream --tags -f

# 4. 切换到 main 分支并进行变基 (Rebase)
info "切换到 main 分支..."
git checkout main

info "正在将您的自定义改动变基 (Rebase) 到 upstream/main 之上..."
if ! git rebase upstream/main; then
    err "Rebase 过程中出现代码冲突！
请解决冲突后执行:
    git add <冲突文件>
    git rebase --continue
若放弃本次合并请执行:
    git rebase --abort"
fi
ok "代码同步并变基成功！您的自定义登录页改动已重新应用在最新代码之上。"

# 恢复之前暂存的改动（如果有）
if [ "$STASHED" = true ]; then
    info "正在恢复之前暂存的工作区改动..."
    git stash pop || true
fi

# 5. 推送最新的 main 分支到您的 GitHub 仓库
info "正在推送更新后的 main 分支到您的 GitHub 仓库 (origin)..."
git push origin main --force-with-lease
ok "main 分支已同步推送到 origin。"

# 6. 计算发布版本号并触发 GitHub Actions 构建
if [ -n "$CUSTOM_TAG" ]; then
    TAG="$CUSTOM_TAG"
else
    # 自动从项目配置文件获取当前版本号
    DETECTED_VER="$(node -p 'try { require("./client/src-tauri/tauri.conf.json").version } catch(e) { "" }')"
    if [ -n "$DETECTED_VER" ]; then
        TAG="v$DETECTED_VER"
    else
        TAG="$(git tag -l 'v*' --sort=-v:refname | head -n 1)"
    fi
fi

info "准备推送版本标签: $TAG"
git tag -f -a "$TAG" -m "Release $TAG"
info "正在推送标签 $TAG 到 GitHub，触发 GitHub Actions 全平台自动构建..."
git push -f origin "$TAG"

ok "Tag $TAG 推送成功！已触发 GitHub Actions 全自动构建。"

# 7. 若开启了本地构建 (--local)，同时在本地编译
if [ "$LOCAL_BUILD" = true ]; then
    echo ""
    info "开始执行本地完整编译..."
    
    info "1/3 编译前端静态资源..."
    npm run build --prefix client
    
    info "2/3 编译 Rust Web Release 二进制..."
    cargo build --release --manifest-path web/Cargo.toml
    
    info "3/3 构建 Web Docker 镜像及离线包..."
    docker build -t airhand-web:latest -f web/Dockerfile .
    docker save -o web/airhand-web.tar airhand-web:latest
    
    ok "本地全部编译完成！"
    echo "  - 二进制: web/target/release/airhand-web"
    echo "  - Docker 镜像包: web/airhand-web.tar"
fi

echo ""
echo -e "${GREEN}====================================================${RESET}"
echo -e "${GREEN} 全部同步与触发工作已完成！${RESET}"
echo -e "${GREEN} 您可在以下地址查看 GitHub Actions 构建进度与 Release 产物:${RESET}"
echo -e "${BLUE} https://github.com/wuhen8/airhand/actions${RESET}"
echo -e "${GREEN}====================================================${RESET}"
