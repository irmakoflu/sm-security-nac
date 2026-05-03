import redis
import json
from datetime import datetime
from fastapi import FastAPI, Depends, HTTPException
from sqlalchemy.orm import Session
from pydantic import BaseModel
from typing import Dict, Any, Optional
import re

from database import init_db, get_db
from models import RadCheck, RadReply, RadAcct, MacAuth, RadUserGroup, RadGroupReply
from security import verify_password

init_db()

app = FastAPI(title="S3M NAC Policy Engine")

redis_client = redis.Redis(host="nac_redis_final", port=6379, decode_responses=True)


class AuthRequest(BaseModel):
    username: str
    password: str


# --- YARDIMCI FONKSİYONLAR ---

def check_rate_limit(username: str):
    """Hatalı giriş denemelerini Redis üzerinden kısıtlar."""
    retry_key = f"limit:{username}"
    retries = redis_client.get(retry_key)
    if retries and int(retries) >= 5:
        raise HTTPException(
            status_code=429,
            detail="Çok fazla hatalı deneme! 5 dakika bekleyin."
        )


def increment_failed_attempt(username: str):
    """Başarısız girişte sayacı artırır, 5 dakika sonra sıfırlar."""
    retry_key = f"limit:{username}"
    redis_client.incr(retry_key)
    redis_client.expire(retry_key, 300)


# --- ENDPOINT'LER ---

@app.post("/auth")
async def authenticate_user(request: AuthRequest, db: Session = Depends(get_db)):
    """Kullanıcı kimlik doğrulama — FreeRADIUS rlm_rest buraya istek atar."""
    
    check_rate_limit(request.username)

    user = db.query(RadCheck).filter(RadCheck.username == request.username).first()
    if not user:
        return {"Reply-Message": "user not found"}

    if user.attribute == "Bcrypt-Password":
        if not verify_password(request.password, user.value):
            increment_failed_attempt(request.username)
            return {"Reply-Message": "bad password"}
    else:
        return {"Reply-Message": f"unsupported attribute: {user.attribute}"}

    redis_client.delete(f"limit:{request.username}")

    return {
        "Auth-Type": "Accept",
        "Reply-Message": "ok"
    }


@app.post("/authorize")
async def authorize_user(request: AuthRequest, db: Session = Depends(get_db)):
    """Yetkilendirme — normal kullanıcı veya MAB cihazı ayırt eder."""
    
    mac_pattern = re.compile(r'^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$')
    is_mac = mac_pattern.match(request.username)
    
    if is_mac:
        mac = request.username.upper()
        device = db.query(MacAuth).filter(MacAuth.macaddress == mac).first()
        
        if not device:
            return {"Reply-Message": "unknown device", "Auth-Type": "Reject"}
        
        if device.policy == "reject":
            return {"Reply-Message": "device rejected", "Auth-Type": "Reject"}
        
        return {
            "Auth-Type": "Accept",
            "Tunnel-Type": "13",
            "Tunnel-Medium-Type": "6",
            "Tunnel-Private-Group-Id": device.vlan,
            "Reply-Message": f"MAB accepted: {device.description}"
        }
    
    else:
        # Kullanıcının grubunu bul
        user_group = db.query(RadUserGroup).filter(
            RadUserGroup.username == request.username
        ).order_by(RadUserGroup.priority).first()

        response_data = {}

        if user_group:
            # Grup bazlı attribute'leri al
            group_attrs = db.query(RadGroupReply).filter(
                RadGroupReply.groupname == user_group.groupname
            ).all()
            for attr in group_attrs:
                response_data[attr.attribute] = attr.value
            response_data["Reply-Message"] = f"group: {user_group.groupname}"
        else:
            # Grup yoksa kullanıcı bazlı attribute'lere bak
            reply_attrs = db.query(RadReply).filter(
                RadReply.username == request.username
            ).all()
            for attr in reply_attrs:
                response_data[attr.attribute] = attr.value
            response_data["Reply-Message"] = "authorized"

        response_data["Auth-Type"] = "Accept"
        return response_data


@app.post("/accounting")
async def accounting_record(data: Dict[str, Any], db: Session = Depends(get_db)):
    """Accounting — Start / Interim-Update / Stop paketlerini işler."""
    
    def extract(field: str, default: str = "") -> str:
        val = data.get(field, {})
        if isinstance(val, dict):
            return val.get("value", [default])[0]
        return str(val) if val else default

    user       = extract("User-Name", "Unknown")
    status     = extract("Acct-Status-Type")
    session_id = extract("Acct-Session-Id")
    nas_ip     = extract("NAS-IP-Address")
    in_octets  = int(extract("Acct-Input-Octets", "0"))
    out_octets = int(extract("Acct-Output-Octets", "0"))

    if status == "Start":
        new_log = RadAcct(
            username=user,
            acctsessionid=session_id,
            nasipaddress=nas_ip,
            acctstatustype="Start",
            acctstarttime=datetime.now(),
            inputoctets=0,
            outputoctets=0
        )
        db.add(new_log)
        session_data = json.dumps({
            "username": user,
            "nas_ip": nas_ip,
            "start_time": datetime.now().isoformat()
        })
        redis_client.set(f"session:{session_id}", session_data)

    elif status == "Interim-Update":
        log = db.query(RadAcct).filter(RadAcct.acctsessionid == session_id).first()
        if log:
            log.inputoctets    = in_octets
            log.outputoctets   = out_octets
            log.acctstatustype = "Interim-Update"
        existing = redis_client.get(f"session:{session_id}")
        if existing:
            session_data = json.loads(existing)
            session_data["input_octets"]  = in_octets
            session_data["output_octets"] = out_octets
            redis_client.set(f"session:{session_id}", json.dumps(session_data))

    elif status == "Stop":
        log = db.query(RadAcct).filter(RadAcct.acctsessionid == session_id).first()
        if log:
            stop_time = datetime.now()
            log.acctstoptime   = stop_time
            log.acctstatustype = "Stop"
            log.inputoctets    = in_octets
            log.outputoctets   = out_octets
            if log.acctstarttime:
                delta = stop_time - log.acctstarttime
                log.acctsessiontime = int(delta.total_seconds())
        redis_client.delete(f"session:{session_id}")

    db.commit()
    return {"status": "success"}


@app.get("/users")
async def list_users(db: Session = Depends(get_db)):
    """Tüm kullanıcıları ve MAC cihazlarını listeler."""
    
    # Normal kullanıcılar
    users = db.query(RadCheck).all()
    result = []

    for u in users:
        replies = db.query(RadReply).filter(RadReply.username == u.username).all()
        reply_map = {r.attribute: r.value for r in replies}
        failed_attempts = redis_client.get(f"limit:{u.username}")
        result.append({
            "type": "user",
            "username": u.username,
            "attribute": u.attribute,
            "vlan": reply_map.get("Tunnel-Private-Group-Id", "N/A"),
            "framed_ip": reply_map.get("Framed-IP-Address", "N/A"),
            "failed_attempts": int(failed_attempts) if failed_attempts else 0,
            "locked": int(failed_attempts) >= 5 if failed_attempts else False
        })

    # MAC cihazları
    devices = db.query(MacAuth).all()
    for d in devices:
        result.append({
            "type": "mac_device",
            "username": d.macaddress,
            "description": d.description,
            "policy": d.policy,
            "vlan": d.vlan,
            "framed_ip": "N/A",
            "failed_attempts": 0,
            "locked": False
        })

    return {"users": result, "total": len(result)}


@app.get("/sessions/active")
async def get_active_sessions():
    """Redis'teki aktif oturumları detaylı döner."""
    
    keys = redis_client.keys("session:*")
    sessions = []

    for key in keys:
        raw = redis_client.get(key)
        if raw:
            try:
                session_data = json.loads(raw)
                session_data["session_id"] = key.replace("session:", "")
                sessions.append(session_data)
            except json.JSONDecodeError:
                sessions.append({
                    "session_id": key.replace("session:", ""),
                    "username": raw
                })

    return {
        "active_sessions_count": len(sessions),
        "sessions": sessions
    }
@app.get("/accounting/history")
async def get_accounting_history(db: Session = Depends(get_db)):
    """Tüm accounting kayıtlarını döner."""
    
    records = db.query(RadAcct).order_by(RadAcct.acctstarttime.desc()).all()
    result = []
    
    for r in records:
        result.append({
            "username": r.username,
            "session_id": r.acctsessionid,
            "nas_ip": r.nasipaddress,
            "status": r.acctstatustype,
            "start_time": r.acctstarttime.isoformat() if r.acctstarttime else None,
            "stop_time": r.acctstoptime.isoformat() if r.acctstoptime else None,
            "duration_seconds": r.acctsessiontime,
            "input_octets": r.inputoctets,
            "output_octets": r.outputoctets
        })
    
    return {"records": result, "total": len(result)}