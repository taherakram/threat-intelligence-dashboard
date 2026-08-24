import asyncio
import json
import websockets


async def test_websocket():

    uri = "ws://127.0.0.1:8000/ws/logs"

    async with websockets.connect(uri) as websocket:

        print("Connected to WebSocket")

        while True:

            message = await websocket.recv()

            data = json.loads(message)

            print("\nReceived event:")
            print(json.dumps(data, indent=4))


asyncio.run(test_websocket())
