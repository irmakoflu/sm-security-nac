from sqlalchemy import Column, Integer, String, DateTime
from sqlalchemy.ext.declarative import declarative_base

Base = declarative_base()

class RadCheck(Base): 
    __tablename__ = 'radcheck'
    id = Column(Integer, primary_key=True)
    username = Column(String(64), index=True)
    attribute = Column(String(64))
    op = Column(String(2), default=':=')
    value = Column(String(253))

class RadReply(Base): 
    __tablename__ = 'radreply'
    id = Column(Integer, primary_key=True)
    username = Column(String(64), index=True)
    attribute = Column(String(64))
    op = Column(String(2), default='=')
    value = Column(String(253))

class RadAcct(Base):
    __tablename__ = 'radacct'
    radacctid = Column(Integer, primary_key=True)
    acctsessionid = Column(String(64), index=True)
    username = Column(String(64))
    nasipaddress = Column(String(15))
    acctstatustype = Column(String(32))
    acctstarttime = Column(DateTime)
    acctstoptime = Column(DateTime)
    acctsessiontime = Column(Integer)
    inputoctets = Column(Integer)
    outputoctets = Column(Integer)

class MacAuth(Base):
    __tablename__ = 'macauth'
    id = Column(Integer, primary_key=True)
    macaddress = Column(String(17), unique=True, index=True)
    description = Column(String(128))
    policy = Column(String(32), default='allow')
    vlan = Column(String(10), default='30')

class RadUserGroup(Base):
    __tablename__ = 'radusergroup'
    id = Column(Integer, primary_key=True)
    username = Column(String(64), index=True)
    groupname = Column(String(64))
    priority = Column(Integer, default=1)

class RadGroupReply(Base):
    __tablename__ = 'radgroupreply'
    id = Column(Integer, primary_key=True)
    groupname = Column(String(64), index=True)
    attribute = Column(String(64))
    op = Column(String(2), default='=')
    value = Column(String(253))