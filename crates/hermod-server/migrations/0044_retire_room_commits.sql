-- Replay now needs the signed transition and all its backing.
-- Old changes cannot prove that. Keep the frozen sealed head in
-- rooms until an existing member adopts it or the room retires.
DROP TABLE room_commits;
