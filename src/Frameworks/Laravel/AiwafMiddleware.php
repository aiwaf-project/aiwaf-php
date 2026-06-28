<?php

namespace AIWAF\Frameworks\Laravel;

use Closure;
use AIWAF\AIWAF;
use Illuminate\Http\Request;

class AiwafMiddleware
{
    public function handle(Request $request, Closure $next)
    {
        // Run AIWAF core engine protections
        AIWAF::protect();

        return $next($request);
    }
}
