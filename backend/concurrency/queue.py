import asyncio
from typing import Callable, Any

class PriorityQueueManager:
    def __init__(self):
        self.high_priority = asyncio.Queue()
        self.low_priority = asyncio.Queue()

    async def enqueue(self, task: Callable, priority: str = "low", *args, **kwargs):
        """Enqueue task based on assigned priority (e.g., from risk score)."""
        task_item = (task, args, kwargs)
        
        if priority == "high":
            await self.high_priority.put(task_item)
        else:
            await self.low_priority.put(task_item)

    async def get_next_task(self):
        """Fetch next task, prioritizing the high_priority queue."""
        if not self.high_priority.empty():
            return await self.high_priority.get()
        if not self.low_priority.empty():
            return await self.low_priority.get()
        return None
