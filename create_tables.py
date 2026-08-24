from database import engine
from schema import metadata

try:
    metadata.create_all(engine)
    print("Database connection successful")
    print("Tables created successfully")

except Exception as error:
    print("Database error:")
    print(error)
