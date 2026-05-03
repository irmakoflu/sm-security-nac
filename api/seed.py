from database import SessionLocal
from models import RadCheck, RadReply, MacAuth, RadUserGroup, RadGroupReply
from security import get_password_hash

def run_seed():
    db = SessionLocal()
    
    # --- Kullanıcı seed ---
    test_user = "ali_test"
    test_pass = "GizliSifre123!"
    hashed_pass = get_password_hash(test_pass)
    
    existing = db.query(RadCheck).filter(RadCheck.username == test_user).first()
    if not existing:
        user_entry = RadCheck(
            username=test_user,
            attribute="Bcrypt-Password",
            op=":=",
            value=hashed_pass
        )
        db.add(user_entry)
        
        vlan_entry = RadReply(
            username=test_user,
            attribute="Tunnel-Private-Group-Id",
            op="=",
            value="50"
        )
        ip_entry = RadReply(
            username=test_user,
            attribute="Framed-IP-Address",
            op="=",
            value="10.50.0.101"
        )
        db.add_all([vlan_entry, ip_entry])
        db.commit()
        print(f"✅ Başarılı: {test_user} oluşturuldu, VLAN 50 atandı.")
    else:
        print("ℹ️ Kullanıcı zaten mevcut.")

    # --- MAB cihaz seed ---
    test_devices = [
        MacAuth(macaddress="AA:BB:CC:DD:EE:FF", description="Ofis Yazıcısı", policy="allow", vlan="30"),
        MacAuth(macaddress="11:22:33:44:55:66", description="IP Telefon", policy="allow", vlan="40"),
        MacAuth(macaddress="DE:AD:BE:EF:00:01", description="Yasaklı Cihaz", policy="reject", vlan="30"),
    ]
    
    for device in test_devices:
        existing = db.query(MacAuth).filter(MacAuth.macaddress == device.macaddress).first()
        if not existing:
            db.add(device)
            print(f"✅ MAC eklendi: {device.macaddress} — {device.description}")
        else:
            print(f"ℹ️ MAC zaten mevcut: {device.macaddress}")
    
    db.commit()

    # --- Grup seed ---
    groups = [
        # admin grubu — VLAN 10
        RadGroupReply(groupname="admin", attribute="Tunnel-Type", op="=", value="13"),
        RadGroupReply(groupname="admin", attribute="Tunnel-Medium-Type", op="=", value="6"),
        RadGroupReply(groupname="admin", attribute="Tunnel-Private-Group-Id", op="=", value="10"),
        # employee grubu — VLAN 20
        RadGroupReply(groupname="employee", attribute="Tunnel-Type", op="=", value="13"),
        RadGroupReply(groupname="employee", attribute="Tunnel-Medium-Type", op="=", value="6"),
        RadGroupReply(groupname="employee", attribute="Tunnel-Private-Group-Id", op="=", value="20"),
        # guest grubu — VLAN 30
        RadGroupReply(groupname="guest", attribute="Tunnel-Type", op="=", value="13"),
        RadGroupReply(groupname="guest", attribute="Tunnel-Medium-Type", op="=", value="6"),
        RadGroupReply(groupname="guest", attribute="Tunnel-Private-Group-Id", op="=", value="30"),
    ]

    for g in groups:
        existing = db.query(RadGroupReply).filter(
            RadGroupReply.groupname == g.groupname,
            RadGroupReply.attribute == g.attribute
        ).first()
        if not existing:
            db.add(g)
            print(f"✅ Grup eklendi: {g.groupname} — {g.attribute}={g.value}")

    # ali_test'i employee grubuna ata
    ug_existing = db.query(RadUserGroup).filter(
        RadUserGroup.username == test_user
    ).first()
    if not ug_existing:
        db.add(RadUserGroup(username=test_user, groupname="employee", priority=1))
        print(f"✅ {test_user} → employee grubuna atandı")

    db.commit()
    db.close()

if __name__ == "__main__":
    run_seed()