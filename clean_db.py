import sqlite3
conn = sqlite3.connect('cameras.db')
conn.execute("DELETE FROM cameras WHERE username LIKE '%http%' OR username LIKE '%www.%' OR username LIKE '%.com%' OR username LIKE '%.pl%' OR username LIKE 'HTTP%' OR username LIKE '%serv%' OR username LIKE '%Server%' OR password LIKE '%http%'")
conn.commit()
print('Cleaned, rows left:', conn.execute('SELECT COUNT(1) FROM cameras').fetchone()[0])
conn.close()
