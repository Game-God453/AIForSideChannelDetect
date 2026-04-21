# 使用官方的 Python 3.12 瘦身镜像作为基础镜像
FROM python:3.12-slim

# 设置非交互环境变量以避免安装过程中的卡顿
ENV DEBIAN_FRONTEND=noninteractive

# 替换 apt 源为清华源以加速国内下载 
RUN sed -i 's/deb.debian.org/mirrors.tuna.tsinghua.edu.cn/g' /etc/apt/sources.list.d/debian.sources

# 更新 apt 源并安装所有所需的系统依赖
RUN apt-get update && apt-get install -y \
    build-essential \
    gcc-multilib \
    g++-multilib \
    libc6-dev-i386 \
    cmake \
    clang \
    llvm \
    git \
    wget \
    curl \
    unzip \
    default-jre \
    zlib1g-dev \
    libssl-dev \
    net-tools \
    && rm -rf /var/lib/apt/lists/*

# 设置全局 LLVM 环境给 wllvm 使用
ENV LLVM_COMPILER=clang

# 将本地已经打包好的 joern-cli.tar.gz 拷贝并解压到 /opt/ 目录下
COPY joern-cli.tar.gz /tmp/
RUN tar -xzf /tmp/joern-cli.tar.gz -C /opt/ \
    && rm /tmp/joern-cli.tar.gz \
    && ln -s /opt/joern-cli/joern /usr/local/bin/joern \
    && ln -s /opt/joern-cli/joern-parse /usr/local/bin/joern-parse

# 设置工作目录
WORKDIR /app

# 拷贝 requirements.txt 进行 Python 依赖的安装
COPY requirements.txt .
RUN pip install --no-cache-dir -i https://pypi.tuna.tsinghua.edu.cn/simple -r requirements.txt

# 将整个项目的所有前端集成代码拷贝至容器对应工作目录
COPY . .

# 暴露 Flask 接口使用的端口
EXPOSE 5000

# 运行主服务
CMD ["python", "server.py"]
