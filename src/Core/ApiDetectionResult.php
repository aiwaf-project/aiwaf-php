<?php

namespace AIWAF\Core;

class ApiDetectionResult
{
    public bool $isApi;
    public string $responseType;
    public string $payloadType;
    public float $confidence;
    public array $signals;
    public bool $requestBody;
    public float $formConfidence;
    public array $formSignals;

    public function __construct(
        bool $isApi,
        string $responseType,
        string $payloadType,
        float $confidence,
        array $signals,
        bool $requestBody = false,
        float $formConfidence = 0.0,
        array $formSignals = []
    ) {
        $this->isApi = $isApi;
        $this->responseType = $responseType;
        $this->payloadType = $payloadType;
        $this->confidence = $confidence;
        $this->signals = $signals;
        $this->requestBody = $requestBody;
        $this->formConfidence = $formConfidence;
        $this->formSignals = $formSignals;
    }
}
