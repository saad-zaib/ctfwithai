<?php

use Illuminate\Support\Facades\Route;
use App\Http\Controllers\CardController;

Route::get('/', function () {
    return redirect('/create');
});

Route::get('/create', [CardController::class, 'showForm']);
Route::post('/create', [CardController::class, 'create']);
