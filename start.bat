@echo off
cd /d "%~dp0"
if exist .env.local (echo 已找到 .env.local，将由 app.py 自动加载) else (echo 提示: 可复制 .env.local.example 为 .env.local)
echo 正在检查依赖...
python -c "import flask_cors" 2>nul || (
    echo 首次运行，正在安装依赖（约 1-2 分钟）...
    pip install flask flask-cors flask-sqlalchemy pycryptodome requests cryptography -q
)
echo.
echo 启动服务: http://localhost:5000
echo 支付页示例: http://localhost:5000/b/你的分部slug/
echo 管理后台:   http://localhost:5000/admin/login
echo 按 Ctrl+C 可停止
echo.
python app.py
pause
