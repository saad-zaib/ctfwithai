<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class CardController extends Controller
{
    public function showForm()
    {
        return view('create');
    }

    public function create(Request $request)
    {
        // EXPLOIT_NOTES: Submit Blade payloads like {{ getenv('FLAG') }} in the message field.
        // The payload is passed directly to the view and rendered unescaped in preview.blade.php,
        // allowing server-side template expression execution and flag disclosure.
        return view('preview', ['message' => $request->input('message')]);
    }
}
