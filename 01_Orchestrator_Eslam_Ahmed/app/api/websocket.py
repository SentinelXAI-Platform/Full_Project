import asyncio
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from typing import List

class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []
        self.loop = None

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        self.loop = asyncio.get_running_loop()

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: str):
        for connection in list(self.active_connections):
            try:
                await connection.send_text(message)
            except Exception:
                pass

    def broadcast_sync(self, message: str):
        """Thread-safe and instant broadcast for synchronous worker tools and callbacks."""
        if not self.active_connections:
            return
        try:
            target_loop = self.loop
            if target_loop and target_loop.is_running():
                asyncio.run_coroutine_threadsafe(self.broadcast(message), target_loop)
            else:
                try:
                    cur_loop = asyncio.get_event_loop()
                    if cur_loop.is_running():
                        cur_loop.create_task(self.broadcast(message))
                    else:
                        cur_loop.run_until_complete(self.broadcast(message))
                except Exception:
                    pass
        except Exception:
            pass

manager = ConnectionManager()
router = APIRouter(tags=["WebSockets"])

@router.websocket("/ws/assessment")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
            # Echo or process incoming socket messages if needed
    except WebSocketDisconnect:
        manager.disconnect(websocket)
