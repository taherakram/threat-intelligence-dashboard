from sqlalchemy import (
    MetaData,
    Table,
    Column,
    Integer,
    String,
    Text,
    DateTime,
    Boolean,
    Float,
    ForeignKey,
    JSON,
    func
)

metadata = MetaData()


logs = Table(
    "logs",
    metadata,

    Column("id", Integer, primary_key=True),

    Column(
        "timestamp",
        DateTime,
        nullable=False
    ),

    Column(
        "source_ip",
        String(45),
        nullable=True,
        index=True
    ),

    Column(
        "destination_ip",
        String(45),
        nullable=True,
        index=True
    ),

    Column(
        "event_type",
        String(100),
        nullable=False,
        index=True
    ),

    Column(
        "severity",
        String(50),
        nullable=False,
        index=True
    ),

    Column(
        "raw_message",
        Text,
        nullable=False
    ),

    Column(
        "parsed_data",
        JSON,
        nullable=True
    ),

    Column(
        "created_at",
        DateTime,
        nullable=False,
        server_default=func.now()
    )
)


threat_alerts = Table(
    "threat_alerts",
    metadata,

    Column("id", Integer, primary_key=True),

    Column(
        "log_id",
        Integer,
        ForeignKey("logs.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    ),

    Column(
        "threat_type",
        String(100),
        nullable=False,
        index=True
    ),

    Column(
        "threat_score",
        Float,
        nullable=False
    ),

    Column(
        "description",
        Text,
        nullable=False
    ),

    Column(
        "is_resolved",
        Boolean,
        nullable=False,
        server_default="false"
    ),

    Column(
        "created_at",
        DateTime,
        nullable=False,
        server_default=func.now()
    )
)


ip_blacklist = Table(
    "ip_blacklist",
    metadata,

    Column("id", Integer, primary_key=True),

    Column(
        "ip",
        String(45),
        nullable=False,
        unique=True,
        index=True
    ),

    Column(
        "created_at",
        DateTime,
        nullable=False,
        server_default=func.now()
    )
)
