<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Greeting Card Studio</title>
    <style>
        body {
            margin: 0;
            font-family: Arial, sans-serif;
            background: #1a1a2e;
            color: #eaeaea;
            min-height: 100vh;
            display: flex;
            justify-content: center;
            align-items: center;
        }
        .card {
            width: 100%;
            max-width: 520px;
            background: #16213e;
            padding: 30px;
            border-radius: 12px;
            box-shadow: 0 8px 30px rgba(0,0,0,0.35);
        }
        h1 {
            margin-top: 0;
            text-align: center;
            color: #ffffff;
        }
        p {
            color: #b8c1ec;
            text-align: center;
            margin-bottom: 24px;
        }
        textarea {
            width: 100%;
            min-height: 140px;
            border: 1px solid #3a3f6b;
            border-radius: 8px;
            padding: 12px;
            background: #0f3460;
            color: #fff;
            resize: vertical;
            font-size: 15px;
            box-sizing: border-box;
        }
        button {
            width: 100%;
            margin-top: 16px;
            padding: 12px;
            border: none;
            border-radius: 8px;
            background: #e94560;
            color: #fff;
            font-size: 16px;
            cursor: pointer;
            font-weight: bold;
        }
        button:hover {
            opacity: 0.92;
        }
    </style>
</head>
<body>
    <div class="card">
        <h1>Greeting Card Studio</h1>
        <p>Create a heartfelt message and preview your card instantly.</p>
        <form method="POST" action="/create">
            @csrf
            <textarea name="message" placeholder="Write your greeting here..." required></textarea>
            <button type="submit">Preview Card</button>
        </form>
    </div>
</body>
</html>
