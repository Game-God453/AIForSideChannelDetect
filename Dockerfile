# 使用官方的 Python 3.12 瘦身镜像作为基础镜像
FROM python:3.12-slim

# 设置非交互环境变量以避免安装过程中的卡顿
ENV DEBIAN_FRONTEND=noninteractive

# 更新 apt 源并安装所有所需的系统依赖
# 包括构建工具、C/C++ 编译器 (clang)、Java (Joern需要)
RUN apt-get update && apt-get install -y \
    build-essential \
    cmake \
    clang \
    llvm \
    git \
    wget \
    curl \
    unzip \
    default-jre \
    && rm -rf /var/lib/apt/lists/*

# 设置全局 LLVM 环境给 wllvm 使用
ENV LLVM_COMPILER=clang

# 下载并安装适用于独立环境的 joern-cli 预编译包
RUN wget https://github.com/joernio/joern/releases/latest/download/joern-cli.zip -O /tmp/joern-cli.zip \
    && unzip /tmp/joern-cli.zip -d /opt/ \
    && rm /tmp/joern-cli.zip \
    && ln -s /opt/joern-cli/joern /usr/local/bin/joern \
    && ln -s /opt/joern-cli/joern-parse /usr/local/bin/joern-parse

# 设置工作目录
WORKDIR /app

# 先拷贝 requirements.txt 进行 Python 依赖的安装 (利用 Docker 层缓存)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# 将整个项目的所有前端集成代码拷贝至容器对应工作目录
COPY . .

# 暴露 Flask 接口使用的端口
EXPOSE 5000

# 运行主服务
CMD ["python", "server.py"]
