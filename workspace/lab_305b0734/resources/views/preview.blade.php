<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Card Preview</title>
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
            max-width: 620px;
            background: #16213e;
            padding: 34px;
            border-radius: 12px;
            box-shadow: 0 8px 30px rgba(0,0,0,0.35);
        }
        h1 {
            margin-top: 0;
            text-align: center;
            color: #ffffff;
        }
        .preview {
            margin-top: 20px;
            background: #0f3460;
            border: 1px solid #3a3f6b;
            border-radius: 8px;
            padding: 18px;
            font-size: 18px;
            line-height: 1.5;
            color: #f9f9f9;
            min-height: 90px;
        }
        a {
            display: inline-block;
            margin-top: 18px;
            color: #e94560;
            text-decoration: none;
            font-weight: bold;
        }
    </style>
</head>
<body>
    <div class="card">
        <h1>Your Card Preview</h1>
        <div class="preview">
            {{-- VULNERABLE: ssti --}}
            {!! $message !!}
        </div>
        <a href="/create">← Create another</a>
    </div>
</body>
</html>
