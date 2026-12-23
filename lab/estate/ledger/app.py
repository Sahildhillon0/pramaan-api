from flask import Blueprint, Flask

app = Flask(__name__)
entries = Blueprint("entries", __name__, url_prefix="/ledger/entries")


@entries.route("/<int:entry>")
def entry(entry):
    return {"id": entry}


@entries.route("", methods=["POST"])
def add():
    return {"ok": True}


@app.get("/reports/export")
def export():
    return {"rows": []}


app.register_blueprint(entries)
