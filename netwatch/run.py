from flask import Flask, render_template
from core.sniffer import SnifferEngine
import threading

app = Flask(__name__)
sniffer = SnifferEngine()

@app.route('/')
def dashboard():
    return render_template('dashboard/index.html', packet_count=len(sniffer.packets))

def run_app():
    sniffer.start()
    app.run(port=5001, debug=True, use_reloader=False)

if __name__ == '__main__':
    run_app()
