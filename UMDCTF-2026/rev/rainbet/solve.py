import json, hmac, hashlib, sys, time
import requests
import websocket
from rainbet import generate_game, max_safe_steps

HOST = "rainbet.challs.umdctf.io"
BASE = f"https://{HOST}"
WS = f"wss://{HOST}/ws"

s = requests.Session()
info = s.get(f"{BASE}/api/sessioninfo", verify=False).json()
print("session:", info)
sid = info["session_id"]
secret = bytes.fromhex(info["secret"])

cookie_header = "; ".join(f"{c.name}={c.value}" for c in s.cookies)

def sign(view: str) -> str:
    return hmac.new(secret, view.encode(), hashlib.sha256).hexdigest()

ws = websocket.create_connection(WS, header=[f"Cookie: {cookie_header}"])

def recv():
    return json.loads(ws.recv())

def send(obj):
    ws.send(json.dumps(obj))

hello = recv()
print("hello:", hello)
streak = hello["streak"]
target = hello["target"]
game = hello["game"]
revealed = list(game.get("revealed", []))
crossed = game.get("crossed", 0)

while streak < target:
    # Predict game
    predicted = generate_game(sid, streak)
    assert predicted["type"] == game["type"], (predicted, game)

    if game["type"] == "mines":
        mines = set(predicted["mines"])
        total = game["grid_size"] ** 2
        safe_tiles = [t for t in range(total) if t not in mines and t not in revealed]
        for t in safe_tiles:
            rev_sorted = ",".join(str(x) for x in sorted(revealed))
            view = f"mines:{streak}:{game['grid_size']}:{game['num_mines']}:{rev_sorted}"
            send({"action": "reveal", "tile": t, "view": view, "sig": sign(view)})
            m = recv()
            if m["kind"] == "state":
                revealed = m["revealed"]
            elif m["kind"] == "result":
                print("result:", m.get("result"), "streak:", m.get("streak"))
                if m.get("complete") or m.get("result") == "complete":
                    print("FLAG:", m.get("flag"))
                    sys.exit(0)
                ng = m["next_game"]
                streak = ng["streak"]
                target = ng["target"]
                game = ng["game"]
                revealed = list(game.get("revealed", []))
                crossed = game.get("crossed", 0)
                break
            else:
                print("unexpected:", m); sys.exit(1)
        else:
            # all safe tiles revealed - cashout? The loop might auto-complete. But we need to cash out maybe
            view = f"mines:{streak}:{game['grid_size']}:{game['num_mines']}:{','.join(str(x) for x in sorted(revealed))}"
            send({"action": "cashout", "view": view, "sig": sign(view)})
            m = recv()
            print("cashout result:", m)
            if m.get("complete") or m.get("result") == "complete":
                print("FLAG:", m.get("flag")); sys.exit(0)
            ng = m["next_game"]
            streak = ng["streak"]; target = ng["target"]; game = ng["game"]
            revealed = list(game.get("revealed", [])); crossed = game.get("crossed", 0)
    else:
        # chicken
        safe = max_safe_steps(predicted["cars"])
        # advance `safe` times, then cashout
        while crossed < safe:
            view = f"chicken:{streak}:{game['steps']}:{crossed}"
            send({"action": "cross", "view": view, "sig": sign(view)})
            m = recv()
            if m["kind"] == "state":
                crossed = m["crossed"]
            elif m["kind"] == "result":
                print("unexpected result mid-cross:", m); sys.exit(1)
            else:
                print("unexpected:", m); sys.exit(1)
        # cashout
        view = f"chicken:{streak}:{game['steps']}:{crossed}"
        send({"action": "cashout", "view": view, "sig": sign(view)})
        m = recv()
        print("chicken result:", m.get("result"), "streak:", m.get("streak"))
        if m.get("complete") or m.get("result") == "complete":
            print("FLAG:", m.get("flag")); sys.exit(0)
        ng = m["next_game"]
        streak = ng["streak"]; target = ng["target"]; game = ng["game"]
        revealed = list(game.get("revealed", [])); crossed = game.get("crossed", 0)

print("done, final streak:", streak)
